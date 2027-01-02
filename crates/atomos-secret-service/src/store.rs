// SPDX-License-Identifier: Apache-2.0

//! The person's secrets: their collections, each item's label, attributes,
//! secret and times, the aliases that name collections, and the secret of
//! each confined app the Secret portal asked for -- in memory as the
//! provider serves them, and on disk as one file sealed under the key the
//! session unlocks ([`crate::unlock`]).
//!
//! **Each secret sealed on its own** ([`Sealed`]), in memory and in the
//! file alike, under the same key, bound to being one of the store's
//! secrets (the file's own seal binds each to its item): opened into secret
//! memory -- which the kernel itself does not map -- only while it is
//! answered with, one at a time. Secret memory counts against the person's
//! memory-lock limit, 8 MiB over all their processes, which a whole store
//! at its bounds would pass many times over: so what the store holds in
//! ordinary memory is what describes each secret and the secret sealed,
//! and secret memory holds a key and the secret in use, a few pages
//! whatever the store holds, and no app that fills the store locks the
//! person out of it (decision 0156 as amended 2026-12-27).
//!
//! **The file** is a line that says what it is, then the store's bytes
//! sealed by atomos's own seal (AES-256-GCM-SIV, `atomos_cryptography::seal`),
//! bound to that line. Its content is replaced whole and synced
//! ([`keep`]): a store is the one it was or the one it became, never half
//! of either.
//!
//! **The bytes inside** are the provider's own, read by [`Store::read`]
//! and written by [`Store::bytes`]: every number little-endian, a text or a
//! sealed secret its length as four bytes and then itself,
//!
//! ```text
//! collections:  u32, then each: id, label, created u64, modified u64,
//!               next u32, items u32, then each item:
//!                 number u32, label, content type, created u64,
//!                 modified u64, attributes u32 and each name and value,
//!                 sealed secret
//! aliases:      u32, then each: name, collection id
//! apps:         u32, then each: app id, sealed secret
//! ```
//!
//! The file's seal holds them together: none of them is dropped, swapped
//! or brought back from another file without its seal shutting. A format
//! of the provider's own rather than one of a codec's, read with every
//! bound held: the reader is held to every input by property tests and the
//! afl target `read_secret_store`: what the seal opened was written by
//! this provider, and anything else is refused, never half read.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::Path;

use atomos_cryptography::seal;
use atomos_secret::{Bytes, Key};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

/// What the file's first line says, and what its seal is bound to: each
/// secret sealed on its own, so that a file of the earlier form, its
/// secrets in the clear inside its seal and its first line `atomos secret
/// store`, is refused by name ([`Error::Foreign`]), never read as sealed
/// secrets that never open. No number says the form (Q-535).
pub const MAGIC: &[u8] = b"atomos secret store, each secret sealed\n";

/// The file the store is kept in, in the provider's directory.
pub const FILE: &str = "secrets";

/// The longest secret an item holds, in bytes: a password, a key, a token,
/// a certificate. What an app keeps beyond it is the app's to keep in a
/// file of its own under a key kept here.
pub const LONGEST_SECRET: usize = 64 * 1024;

/// The longest text -- a label, an attribute's name or value, a content
/// type -- in bytes.
pub const LONGEST_TEXT: usize = 4096;

/// The most attributes an item has.
pub const MOST_ATTRIBUTES: usize = 64;

/// The most items the person keeps, in every collection together.
pub const MOST_ITEMS: usize = 10_000;

/// The most collections.
pub const MOST_COLLECTIONS: usize = 64;

/// The most apps the Secret portal keeps a secret for.
pub const MOST_APPS: usize = 4096;

/// The longest name of a collection's or an alias's, in bytes: an element
/// of an object path.
pub const LONGEST_NAME: usize = 64;

/// The longest app id, in bytes: a bus name's longest.
pub const LONGEST_APP: usize = 255;

/// How long an app's secret is, in bytes, as the Secret portal's back ends
/// make it.
pub const APP_SECRET: usize = 64;

/// The longest secret sealed: [`LONGEST_SECRET`], its nonce and its tag.
pub const LONGEST_SEALED: usize = LONGEST_SECRET + seal::NONCE + seal::TAG;

/// What a secret's own seal is bound to: no other seal of the provider's
/// opens it, nor it another.
const SECRET_SEALED: &[u8] = b"atomos secret store: a secret\n";

/// One secret, sealed on its own under the store's key: what the store
/// holds of it in ordinary memory, opened into secret memory only while it
/// is used ([`Sealed::opened`]). Its bytes are no secret, and say only how
/// long it is.
#[derive(Clone, PartialEq, Eq)]
pub struct Sealed(Vec<u8>);

impl Sealed {
    /// `secret` sealed under `key`.
    ///
    /// # Errors
    ///
    /// [`seal::Error`] where it could not be sealed.
    pub fn new(key: &Key, secret: &[u8]) -> Result<Self, seal::Error> {
        seal::seal(key, secret, SECRET_SEALED).map(Self)
    }

    /// The secret, opened under `key` into secret memory.
    ///
    /// # Errors
    ///
    /// [`seal::Shut`] where another key sealed it.
    pub fn opened(&self, key: &Key) -> Result<Bytes, seal::Shut> {
        seal::unseal(key, &self.0, SECRET_SEALED).map(Bytes::from)
    }

    /// How long the secret is, in bytes.
    #[must_use]
    pub fn length(&self) -> usize {
        self.0.len().saturating_sub(seal::NONCE + seal::TAG)
    }
}

impl std::fmt::Debug for Sealed {
    /// Its length alone.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Sealed({} bytes)", self.length())
    }
}

/// The collection a store begins with, which the alias `default` names: a
/// person's login keyring, as gnome-keyring names it.
pub const LOGIN: &str = "login";

/// The alias libsecret stores into where an app names no collection.
pub const DEFAULT: &str = "default";

atomos_error::error! {
    /// Why a store's bytes, or its file, are not a store.
    #[derive(Debug)]
    pub enum Error {
        /// A sealed secret shorter than a seal's nonce and tag, which no
        /// sealing writes.
        #[error(
            "the sealed secret at byte {at} is {length} bytes, shorter than a seal's nonce and tag"
        )]
        Short {
            /// Where.
            at: usize,
            /// What it says.
            length: usize,
        },
        /// The bytes end before what they say comes.
        #[error("the store ends {needed} bytes before what it says comes, at byte {at}")]
        Truncated {
            /// Where.
            at: usize,
            /// How many more were needed.
            needed: usize,
        },
        /// A text is not UTF-8.
        #[error("a text at byte {at} is not UTF-8")]
        Text {
            /// Where.
            at: usize,
        },
        /// A length or a count beyond the store's bounds.
        #[error("{what} at byte {at} is {length}, beyond the store's {most}")]
        Bound {
            /// What it counts.
            what: &'static str,
            /// Where.
            at: usize,
            /// What it says.
            length: usize,
            /// The most there may be.
            most: usize,
        },
        /// A name that is no element of an object path, or no app's id.
        #[error("{name:?} is no {what}")]
        Name {
            /// What it names.
            what: &'static str,
            /// The name.
            name: String,
        },
        /// Something out of the order the store is written in, or there
        /// twice: a collection, an item's number, an attribute, an alias, an
        /// app. Each is written in the order of its name, so that a store has
        /// one writing.
        #[error("{what} {name:?} is out of order or there twice")]
        Order {
            /// What.
            what: &'static str,
            /// Its name.
            name: String,
        },
        /// An item numbered 0, or at or past its collection's next number.
        #[error("item {number} of collection {collection} is numbered outside 1 to {next}")]
        Numbered {
            /// The collection.
            collection: String,
            /// The item's number.
            number: u32,
            /// The collection's next number.
            next: u32,
        },
        /// An alias that names no collection.
        #[error("the alias {alias} names {collection}, which is no collection")]
        Dangling {
            /// The alias.
            alias: String,
            /// What it names.
            collection: String,
        },
        /// Bytes after the store's end.
        #[error("{length} bytes come after the store's end")]
        Trailing {
            /// How many.
            length: usize,
        },
        /// The file is not a store's: its first line is not [`MAGIC`]. Named,
        /// as each of the file's errors, by its role, never by its path, which
        /// is below the person's home and which the journal does not hold
        /// (CONTRIBUTING §12d).
        #[error("the secrets' store is not of the provider's format")]
        Foreign,
        /// The file's seal did not open: another key, or bytes changed.
        #[error(
            "the secrets' store did not open under the session's key: another key sealed it, or it \
             was changed"
        )]
        Shut,
        /// The file is not there, and its key is: the store was written with
        /// its key at the person's first start, so it is lost -- never taken
        /// for a first and made again, empty (the owner's D-20261225-0413-3).
        #[error(
            "the secrets' store is not there, and the key it was sealed under is: what the person \
             kept in it is lost, or was taken away. No store is made again, empty: the provider \
             serves nothing until the store is put back from the person's backups"
        )]
        Lost,
        /// The file could not be read or written.
        #[error("the secrets' store could not be {doing}")]
        File {
            /// What was being done: `read`, `written`.
            doing: &'static str,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The store could not be sealed.
        #[error("the store could not be sealed")]
        Unsealed(#[source] seal::Error),
        /// The store's key is not proven on the disk, and nothing is sealed
        /// under it ([`crate::unlock::Kept::proven`]).
        #[error(transparent)]
        Unproven(#[from] crate::unlock::Error),
    }
}

/// One secret of the person's, with what describes it.
#[derive(Debug)]
pub struct Item {
    /// What the person reads it as.
    pub label: String,
    /// What finds it: names and values, which are no secret.
    pub attributes: BTreeMap<String, String>,
    /// The secret, sealed.
    pub secret: Sealed,
    /// What the secret is, as a MIME type: `text/plain`.
    pub content_type: String,
    /// When it was made, in seconds since the epoch.
    pub created: u64,
    /// When it last changed, in seconds since the epoch.
    pub modified: u64,
}

/// A collection of items, numbered within it.
#[derive(Debug)]
pub struct Collection {
    /// What the person reads it as.
    pub label: String,
    /// When it was made.
    pub created: u64,
    /// When it last changed: an item made, changed or deleted.
    pub modified: u64,
    /// The number the next item takes: numbers are never taken again, so
    /// that a path a client holds names the item it named or none.
    pub next: u32,
    /// The items, by their numbers.
    pub items: BTreeMap<u32, Item>,
}

/// Everything the provider keeps.
#[derive(Debug, Default)]
pub struct Store {
    /// The collections, by their ids: the last element of their paths.
    pub collections: BTreeMap<String, Collection>,
    /// The aliases, each naming a collection's id.
    pub aliases: BTreeMap<String, String>,
    /// Each confined app's secret, sealed, by its app id: never an item,
    /// so that no client of the API lists or reads it.
    pub apps: BTreeMap<String, Sealed>,
}

impl Collection {
    /// An empty collection labelled `label`, made `now`.
    #[must_use]
    pub const fn new(label: String, now: u64) -> Self {
        Self {
            label,
            created: now,
            modified: now,
            next: 1,
            items: BTreeMap::new(),
        }
    }
}

impl Store {
    /// A person's first store, made `now`: the login collection, which the
    /// alias `default` names, and nothing in it.
    #[must_use]
    pub fn first(now: u64) -> Self {
        Self {
            collections: BTreeMap::from([(
                LOGIN.to_owned(),
                Collection::new("Login".to_owned(), now),
            )]),
            aliases: BTreeMap::from([(DEFAULT.to_owned(), LOGIN.to_owned())]),
            apps: BTreeMap::new(),
        }
    }

    /// How many items there are, in every collection.
    #[must_use]
    pub fn items(&self) -> usize {
        self.collections
            .values()
            .map(|collection| collection.items.len())
            .sum()
    }

    /// The store's bytes, as [`Store::read`] reads them: in ordinary
    /// memory, as each secret in them is sealed.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.length());
        let writing = &mut out;
        count(writing, self.collections.len());
        for (id, collection) in &self.collections {
            text(writing, id);
            text(writing, &collection.label);
            writing.extend_from_slice(&collection.created.to_le_bytes());
            writing.extend_from_slice(&collection.modified.to_le_bytes());
            writing.extend_from_slice(&collection.next.to_le_bytes());
            count(writing, collection.items.len());
            for (number, item) in &collection.items {
                writing.extend_from_slice(&number.to_le_bytes());
                text(writing, &item.label);
                text(writing, &item.content_type);
                writing.extend_from_slice(&item.created.to_le_bytes());
                writing.extend_from_slice(&item.modified.to_le_bytes());
                count(writing, item.attributes.len());
                for (name, value) in &item.attributes {
                    text(writing, name);
                    text(writing, value);
                }
                field(writing, &item.secret.0);
            }
        }
        count(writing, self.aliases.len());
        for (alias, collection) in &self.aliases {
            text(writing, alias);
            text(writing, collection);
        }
        count(writing, self.apps.len());
        for (app, secret) in &self.apps {
            text(writing, app);
            field(writing, &secret.0);
        }
        out
    }

    /// How long [`Store::bytes`] is.
    #[must_use]
    pub fn length(&self) -> usize {
        let field = |bytes: usize| 4 + bytes;
        let items = |collection: &Collection| -> usize {
            collection
                .items
                .values()
                .map(|item| {
                    4 + field(item.label.len())
                        + field(item.content_type.len())
                        + 16
                        + 4
                        + item
                            .attributes
                            .iter()
                            .map(|(name, value)| field(name.len()) + field(value.len()))
                            .sum::<usize>()
                        + field(item.secret.0.len())
                })
                .sum()
        };
        4 + self
            .collections
            .iter()
            .map(|(id, collection)| {
                field(id.len()) + field(collection.label.len()) + 16 + 4 + 4 + items(collection)
            })
            .sum::<usize>()
            + 4
            + self
                .aliases
                .iter()
                .map(|(alias, collection)| field(alias.len()) + field(collection.len()))
                .sum::<usize>()
            + 4
            + self
                .apps
                .iter()
                .map(|(app, secret)| field(app.len()) + field(secret.0.len()))
                .sum::<usize>()
    }

    /// The store `bytes` say, every one of them read and every bound
    /// held.
    ///
    /// # Errors
    ///
    /// [`Error`] for the first thing that is not as [`Store::bytes`]
    /// writes it.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader { bytes, at: 0 };
        let mut store = Self::default();
        for _ in 0..reader.count("the number of collections", MOST_COLLECTIONS)? {
            let id = reader.name("collection's id")?;
            if store
                .collections
                .last_key_value()
                .is_some_and(|(last, _)| *last >= id)
            {
                return Err(Error::Order {
                    what: "the collection",
                    name: id,
                });
            }
            let collection = reader.collection(&id)?;
            store.collections.insert(id, collection);
        }
        let items = store.items();
        if items > MOST_ITEMS {
            return Err(Error::Bound {
                what: "the number of items in every collection",
                at: reader.at,
                length: items,
                most: MOST_ITEMS,
            });
        }
        for _ in 0..reader.count("the number of aliases", MOST_COLLECTIONS)? {
            let alias = reader.name("alias")?;
            let collection = reader.text()?;
            if !store.collections.contains_key(&collection) {
                return Err(Error::Dangling { alias, collection });
            }
            if store
                .aliases
                .last_key_value()
                .is_some_and(|(last, _)| *last >= alias)
            {
                return Err(Error::Order {
                    what: "the alias",
                    name: alias,
                });
            }
            store.aliases.insert(alias, collection);
        }
        for _ in 0..reader.count("the number of apps", MOST_APPS)? {
            let app = reader.text()?;
            if !app_id(&app) {
                return Err(Error::Name {
                    what: "app's id",
                    name: app,
                });
            }
            if store
                .apps
                .last_key_value()
                .is_some_and(|(last, _)| *last >= app)
            {
                return Err(Error::Order {
                    what: "the app",
                    name: app,
                });
            }
            let secret = reader.secret()?;
            store.apps.insert(app, secret);
        }
        match bytes.len() - reader.at {
            0 => Ok(store),
            length => Err(Error::Trailing { length }),
        }
    }

    /// The store kept in `directory`, opened under `key` -- the key that
    /// is there: a store is written with its key at the person's first
    /// start ([`keep_first`]), so one that is not there is lost.
    ///
    /// # Errors
    ///
    /// [`Error`]: a file that is not there ([`Error::Lost`]), cannot be
    /// read, is not a store's, does not open under `key` or does not read.
    pub fn open(directory: &Path, key: &Key) -> Result<Self, Error> {
        let path = directory.join(FILE);
        // Opened as a vault's file is, held to being a regular file: a named
        // pipe in its place is refused, never waited on by the session.
        let file = match atomos_syscall_process::file::regular(&path).and_then(|mut file| {
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(&mut file, &mut bytes).map(|_| bytes)
        }) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::Lost);
            }
            Err(source) => {
                return Err(Error::File {
                    doing: "read",
                    source,
                });
            }
        };
        let Some(sealed) = file.strip_prefix(MAGIC) else {
            return Err(Error::Foreign);
        };
        // Ordinary memory: what it holds of a secret is sealed again.
        let opened = seal::unseal_carrier(key, sealed, MAGIC).map_err(|_| Error::Shut)?;
        Self::read(&opened)
    }
}

/// A store's `bytes` ([`Store::bytes`]) kept in `directory`, sealed under
/// `key`: the file's content replaced whole, the person's alone, and on the
/// disk before this returns ([`atomos_syscall_process::replacement::replace`]).
///
/// # Errors
///
/// [`Error::Unsealed`] where the seal failed, [`Error::File`] where the
/// file could not be written.
pub fn keep(bytes: &[u8], directory: &Path, key: &Key) -> Result<(), Error> {
    let sealed = seal::seal(key, bytes, MAGIC).map_err(Error::Unsealed)?;
    replace(
        &directory.join(FILE),
        Attributes::mode(0o600),
        Existing::Replaced,
        |mut file| {
            file.write_all(MAGIC)?;
            file.write_all(&sealed)
        },
    )
    .map_err(|source| Error::File {
        doing: "written",
        source,
    })
}

/// A person's first store, `bytes` ([`Store::bytes`] of [`Store::first`]),
/// written in `directory` sealed under `key` -- the key made with it,
/// before that key is linked in its place (`crate::unlock::kept`) -- whole
/// and on the disk before this returns, and never over a store that is
/// there: whether it was written, `false` where another start's store took
/// the place first.
///
/// # Errors
///
/// [`Error::Unsealed`] where the seal failed, [`Error::File`] where the
/// file could not be written.
pub fn keep_first(bytes: &[u8], directory: &Path, key: &Key) -> Result<bool, Error> {
    let sealed = seal::seal(key, bytes, MAGIC).map_err(Error::Unsealed)?;
    match replace(
        &directory.join(FILE),
        Attributes::mode(0o600),
        Existing::Refused,
        |mut file| {
            file.write_all(MAGIC)?;
            file.write_all(&sealed)
        },
    ) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(source) => Err(Error::File {
            doing: "written",
            source,
        }),
    }
}

/// Whether `name` names a collection or an alias: an element of an object
/// path, `[A-Za-z0-9_]`, one to [`LONGEST_NAME`] bytes long.
#[must_use]
pub fn path_name(name: &str) -> bool {
    (1..=LONGEST_NAME).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Whether `app` is an app's id as the portal hands it: a reverse domain
/// name, one to [`LONGEST_APP`] bytes of `[A-Za-z0-9._-]`, with a dot.
#[must_use]
pub fn app_id(app: &str) -> bool {
    (1..=LONGEST_APP).contains(&app.len())
        && app.contains('.')
        && app
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// A count written as four bytes.
fn count(out: &mut Vec<u8>, count: usize) {
    // Every count is bounded far below 2^32 by the store's bounds.
    out.extend_from_slice(&u32::try_from(count).unwrap_or(u32::MAX).to_le_bytes());
}

/// A text written as its length and its bytes.
fn text(out: &mut Vec<u8>, text: &str) {
    field(out, text.as_bytes());
}

/// Bytes written as their length and themselves.
fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    count(out, bytes.len());
    out.extend_from_slice(bytes);
}

/// Where a store's bytes are read.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    /// The next `length` bytes.
    fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let rest = &self.bytes[self.at..];
        let Some(taken) = rest.get(..length) else {
            return Err(Error::Truncated {
                at: self.at,
                needed: length - rest.len(),
            });
        };
        self.at += length;
        Ok(taken)
    }

    fn u32(&mut self) -> Result<u32, Error> {
        let mut word = [0; 4];
        word.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(word))
    }

    fn u64(&mut self) -> Result<u64, Error> {
        let mut word = [0; 8];
        word.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(word))
    }

    /// A length or a count, at most `most`.
    fn count(&mut self, what: &'static str, most: usize) -> Result<usize, Error> {
        let at = self.at;
        let length = usize::try_from(self.u32()?).unwrap_or(usize::MAX);
        if length > most {
            return Err(Error::Bound {
                what,
                at,
                length,
                most,
            });
        }
        Ok(length)
    }

    /// A text of at most [`LONGEST_TEXT`] bytes.
    fn text(&mut self) -> Result<String, Error> {
        let length = self.count("a text's length", LONGEST_TEXT)?;
        let at = self.at;
        let bytes = self.take(length)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| Error::Text { at })
    }

    /// A collection's or an alias's name.
    fn name(&mut self, what: &'static str) -> Result<String, Error> {
        let name = self.text()?;
        if path_name(&name) {
            Ok(name)
        } else {
            Err(Error::Name { what, name })
        }
    }

    /// A sealed secret of at most [`LONGEST_SEALED`] bytes: opened where
    /// it is used, not here.
    fn secret(&mut self) -> Result<Sealed, Error> {
        let at = self.at;
        let length = self.count("a sealed secret's length", LONGEST_SEALED)?;
        if length < seal::NONCE + seal::TAG {
            return Err(Error::Short { at, length });
        }
        Ok(Sealed(self.take(length)?.to_vec()))
    }

    /// The collection `id` after its id: what describes it, and its items,
    /// each numbered below its next number and in order.
    fn collection(&mut self, id: &str) -> Result<Collection, Error> {
        let label = self.text()?;
        let created = self.u64()?;
        let modified = self.u64()?;
        let next = self.u32()?;
        let mut collection = Collection {
            label,
            created,
            modified,
            next,
            items: BTreeMap::new(),
        };
        for _ in 0..self.count("the number of items", MOST_ITEMS)? {
            let number = self.u32()?;
            if number == 0 || number >= next {
                return Err(Error::Numbered {
                    collection: id.to_owned(),
                    number,
                    next,
                });
            }
            if collection
                .items
                .last_key_value()
                .is_some_and(|(last, _)| *last >= number)
            {
                return Err(Error::Order {
                    what: "the item",
                    name: format!("{id}/{number}"),
                });
            }
            let item = self.item()?;
            collection.items.insert(number, item);
        }
        Ok(collection)
    }

    /// An item after its number.
    fn item(&mut self) -> Result<Item, Error> {
        let label = self.text()?;
        let content_type = self.text()?;
        let created = self.u64()?;
        let modified = self.u64()?;
        let mut attributes: BTreeMap<String, String> = BTreeMap::new();
        for _ in 0..self.count("the number of attributes", MOST_ATTRIBUTES)? {
            let name = self.text()?;
            if attributes
                .last_key_value()
                .is_some_and(|(last, _)| *last >= name)
            {
                return Err(Error::Order {
                    what: "the attribute",
                    name,
                });
            }
            let value = self.text()?;
            attributes.insert(name, value);
        }
        Ok(Item {
            label,
            attributes,
            secret: self.secret()?,
            content_type,
            created,
            modified,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_cryptography::seal;
    use atomos_secret::{KEY, Key, SecretBox};
    use proptest::prelude::{any, prop_assert, proptest};

    use super::{
        APP_SECRET, Collection, Error, FILE, Item, LONGEST_NAME, LONGEST_SEALED, MAGIC, Sealed,
        Store, app_id, keep, keep_first, path_name,
    };

    fn key(byte: u8) -> Key {
        SecretBox::new(Box::new([byte; KEY]))
    }

    /// A store with something of every kind in it.
    fn full() -> Store {
        let mut store = Store::first(1_000);
        let login = store.collections.get_mut("login").expect("the login");
        login.items.insert(
            1,
            Item {
                label: "Mail of ada".to_owned(),
                attributes: BTreeMap::from([
                    ("user".to_owned(), "ada".to_owned()),
                    ("xdg:schema".to_owned(), "org.example.Mail".to_owned()),
                ]),
                secret: Sealed::new(&key(1), b"a password").expect("sealed"),
                content_type: "text/plain".to_owned(),
                created: 1_001,
                modified: 1_002,
            },
        );
        login.next = 3;
        store
            .collections
            .insert("other".to_owned(), Collection::new("Other".to_owned(), 7));
        store.aliases.insert("work".to_owned(), "other".to_owned());
        store.apps.insert(
            "org.example.App".to_owned(),
            Sealed::new(&key(1), &[9; APP_SECRET]).expect("sealed"),
        );
        store
    }

    fn same(one: &Store, other: &Store) -> bool {
        one.bytes() == other.bytes()
    }

    #[test]
    fn a_store_reads_back_as_it_was_written_and_says_its_length() {
        for store in [Store::default(), Store::first(5), full()] {
            let written = store.bytes();
            assert_eq!(written.len(), store.length());
            let read = Store::read(&written).expect("read");
            assert!(same(&read, &store));
        }
        let store = full();
        assert_eq!(store.items(), 1);
        let item = &store.collections["login"].items[&1];
        assert_eq!(
            item.secret.opened(&key(1)).expect("opened").expose_secret(),
            b"a password"
        );
        assert_eq!(item.secret.length(), 10);
        assert_eq!(format!("{:?}", item.secret), "Sealed(10 bytes)");
        // Under another key, or as another seal of the provider's, it stays
        // shut.
        assert!(item.secret.opened(&key(2)).is_err());
    }

    #[test]
    fn every_truncation_of_a_store_is_refused() {
        let written = full().bytes();
        let bytes = written.as_slice();
        for length in 0..bytes.len() {
            assert!(Store::read(&bytes[..length]).is_err(), "{length}");
        }
        let mut longer = bytes.to_vec();
        longer.push(0);
        assert_eq!(
            Store::read(&longer).expect_err("refused").to_string(),
            "1 bytes come after the store's end"
        );
    }

    /// The bytes of a store with one collection whose header says what is
    /// handed in, and one item numbered `number`.
    fn one_item(id: &str, next: u32, number: u32, attributes: &[(&str, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        super::count(&mut out, 1);
        super::text(&mut out, id);
        super::text(&mut out, "A label");
        out.extend_from_slice(&[0; 16]);
        out.extend_from_slice(&next.to_le_bytes());
        super::count(&mut out, 1);
        out.extend_from_slice(&number.to_le_bytes());
        super::text(&mut out, "An item");
        super::text(&mut out, "text/plain");
        out.extend_from_slice(&[0; 16]);
        super::count(&mut out, attributes.len());
        for (name, value) in attributes {
            super::text(&mut out, name);
            super::text(&mut out, value);
        }
        super::field(&mut out, &SHORTEST);
        out
    }

    /// A sealed secret's bytes as short as a seal's: no secret at all.
    const SHORTEST: [u8; seal::NONCE + seal::TAG] = [1; seal::NONCE + seal::TAG];

    fn with_ends(mut store: Vec<u8>, ends: &[u8]) -> Vec<u8> {
        store.extend_from_slice(ends);
        store
    }

    #[test]
    fn what_no_store_holds_is_refused_with_its_reason() {
        let nothing_after = [0_u8; 8];
        let refusals = [
            (
                one_item("login", 2, 0, &[]),
                "item 0 of collection login is numbered outside 1 to 2",
            ),
            (
                one_item("login", 2, 2, &[]),
                "item 2 of collection login is numbered outside 1 to 2",
            ),
            (one_item("a/b", 2, 1, &[]), "\"a/b\" is no collection's id"),
            (
                one_item("login", 2, 1, &[("a", "1"), ("a", "2")]),
                "the attribute \"a\" is out of order or there twice",
            ),
        ];
        for (bytes, said) in refusals {
            let bytes = with_ends(bytes, &nothing_after);
            assert_eq!(Store::read(&bytes).expect_err("refused").to_string(), said);
        }
        // An alias to nothing, twice, or named so no path holds it.
        let login = one_item("login", 2, 1, &[]);
        let mut alias = Vec::new();
        super::count(&mut alias, 1);
        super::text(&mut alias, "default");
        super::text(&mut alias, "nothing");
        let dangling = with_ends(with_ends(login.clone(), &alias), &[0; 4]);
        assert_eq!(
            Store::read(&dangling).expect_err("refused").to_string(),
            "the alias default names nothing, which is no collection"
        );
        let mut twice = Vec::new();
        super::count(&mut twice, 2);
        for _ in 0..2 {
            super::text(&mut twice, "default");
            super::text(&mut twice, "login");
        }
        let twice = with_ends(with_ends(login.clone(), &twice), &[0; 4]);
        assert_eq!(
            Store::read(&twice).expect_err("refused").to_string(),
            "the alias \"default\" is out of order or there twice"
        );
        // An app that is none, or there twice.
        let mut apps = vec![0, 0, 0, 0];
        super::count(&mut apps, 1);
        super::text(&mut apps, "noapp");
        super::field(&mut apps, &SHORTEST);
        let bad_app = with_ends(login.clone(), &apps);
        assert_eq!(
            Store::read(&bad_app).expect_err("refused").to_string(),
            "\"noapp\" is no app's id"
        );
        let mut apps = vec![0, 0, 0, 0];
        super::count(&mut apps, 2);
        for _ in 0..2 {
            super::text(&mut apps, "org.example.App");
            super::field(&mut apps, &SHORTEST);
        }
        let app_twice = with_ends(login.clone(), &apps);
        assert_eq!(
            Store::read(&app_twice).expect_err("refused").to_string(),
            "the app \"org.example.App\" is out of order or there twice"
        );
        // A collection or an item twice.
        let mut collections = Vec::new();
        super::count(&mut collections, 2);
        for _ in 0..2 {
            super::text(&mut collections, "login");
            super::text(&mut collections, "Login");
            collections.extend_from_slice(&[0; 16]);
            collections.extend_from_slice(&1_u32.to_le_bytes());
            super::count(&mut collections, 0);
        }
        let collection_twice = with_ends(collections, &nothing_after);
        assert_eq!(
            Store::read(&collection_twice)
                .expect_err("refused")
                .to_string(),
            "the collection \"login\" is out of order or there twice"
        );
        let mut items = one_item("login", 3, 1, &[]);
        // The header said one item: say two, and write the first again.
        items[4 + 4 + 5 + 4 + 7 + 16 + 4..4 + 4 + 5 + 4 + 7 + 16 + 8]
            .copy_from_slice(&2_u32.to_le_bytes());
        let first = one_item("login", 3, 1, &[]);
        let item = first[4 + 4 + 5 + 4 + 7 + 16 + 8..].to_vec();
        let item_twice = with_ends(with_ends(items, &item), &nothing_after);
        assert_eq!(
            Store::read(&item_twice).expect_err("refused").to_string(),
            "the item \"login/1\" is out of order or there twice"
        );
    }

    #[test]
    fn a_length_beyond_the_store_s_bounds_or_a_text_that_is_not_utf_8_is_refused() {
        let mut huge = Vec::new();
        super::count(&mut huge, 65);
        assert_eq!(
            Store::read(&huge).expect_err("refused").to_string(),
            "the number of collections at byte 0 is 65, beyond the store's 64"
        );
        let mut text = Vec::new();
        super::count(&mut text, 1);
        super::field(&mut text, &[0xff]);
        assert_eq!(
            Store::read(&text).expect_err("refused").to_string(),
            "a text at byte 8 is not UTF-8"
        );
        let mut secret = one_item("login", 2, 1, &[]);
        let at = secret.len() - 4 - SHORTEST.len();
        secret[at..at + 4].copy_from_slice(
            &u32::try_from(LONGEST_SEALED + 1)
                .expect("short")
                .to_le_bytes(),
        );
        assert!(matches!(
            Store::read(&secret),
            Err(Error::Bound {
                what: "a sealed secret's length",
                ..
            })
        ));
        // One byte short of the shortest seal: no sealing writes it.
        secret[at..at + 4].copy_from_slice(
            &u32::try_from(seal::NONCE + seal::TAG - 1)
                .expect("short")
                .to_le_bytes(),
        );
        assert_eq!(
            Store::read(&secret).expect_err("refused").to_string(),
            format!(
                "the sealed secret at byte {at} is {} bytes, shorter than a seal's nonce and tag",
                SHORTEST.len() - 1
            )
        );
        assert_eq!(
            Store::read(&[1, 0]).expect_err("refused").to_string(),
            "the store ends 2 bytes before what it says comes, at byte 0"
        );
    }

    #[test]
    fn more_items_than_the_store_holds_in_every_collection_together_are_refused() {
        let mut store = Store::default();
        for collection in 0..2 {
            let mut items = Collection::new(String::new(), 0);
            items.next = 6_000;
            for number in 1..=5_001 {
                items.items.insert(
                    number,
                    Item {
                        label: String::new(),
                        attributes: BTreeMap::new(),
                        secret: Sealed(SHORTEST.to_vec()),
                        content_type: String::new(),
                        created: 0,
                        modified: 0,
                    },
                );
            }
            store.collections.insert(format!("c{collection}"), items);
        }
        let said = Store::read(&store.bytes())
            .expect_err("refused")
            .to_string();
        assert!(
            said.starts_with("the number of items in every collection at byte "),
            "{said}"
        );
        assert!(
            said.ends_with(" is 10002, beyond the store's 10000"),
            "{said}"
        );
    }

    #[test]
    fn names_are_path_elements_and_app_ids_reverse_domain_names() {
        for name in ["login", "a_b", "C9", &"a".repeat(LONGEST_NAME)] {
            assert!(path_name(name), "{name}");
        }
        for name in ["", "a-b", "a/b", "a.b", &"a".repeat(LONGEST_NAME + 1)] {
            assert!(!path_name(name), "{name}");
        }
        for app in ["org.example.App", "org.gnome.Papers", "a.b-c_d"] {
            assert!(app_id(app), "{app}");
        }
        for app in [
            "",
            "noapp",
            "a.b/c",
            "a .b",
            &format!("a.{}", "b".repeat(254)),
        ] {
            assert!(!app_id(app), "{app}");
        }
    }

    #[test]
    fn a_store_is_kept_sealed_and_opens_under_its_key_alone() {
        let dir = tempfile::tempdir().expect("a directory");
        let place = dir.path().join("secrets");
        std::fs::create_dir(&place).expect("made");
        // Nothing kept, and its key there: lost, never a first made again.
        let said = Store::open(&place, &key(1)).expect_err("lost").to_string();
        assert!(
            said.starts_with("the secrets' store is not there, and the key it was sealed under is"),
            "{said}"
        );
        // A first store written once, never over one there.
        assert!(keep_first(&Store::first(42).bytes(), &place, &key(1)).expect("written"));
        assert!(!keep_first(&Store::first(43).bytes(), &place, &key(2)).expect("refused"));
        assert!(same(
            &Store::open(&place, &key(1)).expect("opened"),
            &Store::first(42)
        ));
        let store = full();
        keep(&store.bytes(), &place, &key(1)).expect("kept");
        let file = std::fs::read(place.join(FILE)).expect("read");
        assert!(file.starts_with(MAGIC));
        // The secret is nowhere in the file as it is.
        assert!(!file.windows(10).any(|window| window == b"a password"));
        assert!(same(&Store::open(&place, &key(1)).expect("opened"), &store));
        let said = Store::open(&place, &key(2)).expect_err("shut").to_string();
        assert_eq!(
            said,
            "the secrets' store did not open under the session's key: another key sealed it, or \
             it was changed"
        );
        // Kept again, the file is replaced whole, and nothing is left beside it.
        keep(&Store::first(1).bytes(), &place, &key(1)).expect("kept");
        let names: Vec<_> = std::fs::read_dir(&place)
            .expect("listed")
            .map(|entry| entry.expect("an entry").file_name())
            .collect();
        assert_eq!(names, ["secrets"]);
        std::fs::write(place.join(FILE), b"something else").expect("written");
        let said = Store::open(&place, &key(1))
            .expect_err("foreign")
            .to_string();
        assert_eq!(said, "the secrets' store is not of the provider's format");
    }

    /// Verifies: REQ-SEC-250. Technique: partition -- a store that cannot
    /// be read, one whose directory is not there and one whose file cannot
    /// be replaced; the foreign and the shut store in
    /// `a_store_is_kept_sealed_and_opens_under_its_key_alone`. Oracle: the
    /// journal's content rule (CONTRIBUTING §12d): each is said of "the
    /// secrets' store" and the step that failed, never by the file's path
    /// below the person's home.
    #[test]
    fn a_store_that_cannot_be_read_or_written_is_said_by_its_role() {
        let dir = tempfile::tempdir().expect("a directory");
        // A directory where the file would be.
        std::fs::create_dir(dir.path().join(FILE)).expect("made");
        let said = Store::open(dir.path(), &key(1))
            .expect_err("unread")
            .to_string();
        assert_eq!(said, "the secrets' store could not be read");
        let missing = dir.path().join("missing");
        let said = keep(&full().bytes(), &missing, &key(1))
            .expect_err("unwritten")
            .to_string();
        assert_eq!(said, "the secrets' store could not be written");
        let said = keep_first(&Store::first(0).bytes(), &missing, &key(1))
            .expect_err("unwritten")
            .to_string();
        assert_eq!(said, "the secrets' store could not be written");
        // The new file written, but the rename refused: a directory in the way.
        std::fs::create_dir(dir.path().join(FILE).join("x")).expect("made");
        let said = keep(&full().bytes(), dir.path(), &key(1))
            .expect_err("unwritten")
            .to_string();
        assert_eq!(said, "the secrets' store could not be written");
    }

    /// Verifies: REQ-VAULT-249. Technique: fault-injection -- the store's
    /// directory one the provider cannot write in, a crash before each step
    /// of its one writer, a named pipe and a link in its file's place, a byte
    /// of it changed. Oracle: invariant (REQ-FILE-1: old or new, never
    /// neither; Q-315): a keep refused or cut leaves the store before or the
    /// one kept, whole, and beside it at most the new one under a name of
    /// the writer's own; what is no file is refused at once, by its kind; a
    /// changed byte opens nothing; no secret is in any file in the clear.
    #[test]
    fn a_store_the_world_fails_is_the_one_before_or_the_one_kept_whole() {
        use atomos_syscall_process::replacement::{STAGING_PREFIX, Step, injected};
        use atomos_testkit::faults::{Placed, Tree, changed, cores_refused, holding, placed};
        use atomos_testkit::read_only::ReadOnly;

        assert_eq!(cores_refused().current, Some(0));
        let (old, new) = (Store::first(1), full());
        let either = |at: &std::path::Path, step: &str| {
            let opened = Store::open(at, &key(1)).expect(step);
            assert!(same(&opened, &old) || same(&opened, &new), "{step}");
            assert_eq!(
                holding(at, b"a password"),
                Vec::<std::path::PathBuf>::new(),
                "{step}"
            );
            for name in Tree::of(at).names() {
                let name = name.to_string_lossy();
                assert!(
                    name == FILE || name.starts_with(STAGING_PREFIX),
                    "{step}: {name}"
                );
            }
        };
        let dir = tempfile::tempdir().expect("a directory");
        let at = dir.path();
        keep(&old.bytes(), at, &key(1)).expect("kept");
        let before = Tree::of(at);
        let unwritable = ReadOnly::of([at.to_owned()]).expect("unwritable");
        let said = keep(&new.bytes(), at, &key(1)).expect_err("refused");
        drop(unwritable);
        assert_eq!(
            atomos_error::said(&said),
            "the secrets' store could not be written: Permission denied (os error 13)"
        );
        assert_eq!(Tree::of(at), before);
        either(at, "unwritable");
        for step in Step::ALL {
            let crash = injected::crash_before(step);
            let cut = keep(&new.bytes(), at, &key(1));
            drop(crash);
            assert_eq!(
                cut.as_ref().map_err(|why| atomos_error::said(why)),
                Err(format!(
                    "the secrets' store could not be written: a crash injected before the step \
                     {step:?}"
                )),
                "{step:?}"
            );
            either(at, &format!("{step:?}"));
            keep(&old.bytes(), at, &key(1)).expect("kept again");
        }
        let whole = std::fs::read(at.join(FILE)).expect("read");
        changed(&at.join(FILE), whole.len() / 2);
        assert!(matches!(Store::open(at, &key(1)), Err(Error::Shut)));
        for (kind, why) in [
            (Placed::NamedPipe, "it is a named pipe, not a regular file"),
            (Placed::Link, "it is a symbolic link, not a regular file"),
        ] {
            let elsewhere = tempfile::tempdir().expect("a directory");
            placed(kind, &elsewhere.path().join(FILE));
            let refused = Store::open(elsewhere.path(), &key(1)).expect_err("refused");
            assert_eq!(
                atomos_error::said(&refused),
                format!("the secrets' store could not be read: {why}")
            );
        }
    }

    /// What the child of [`a_store_at_its_bounds_is_served_within_the_memory_lock_limit`]
    /// is told to be by.
    const ROLE: &str = "ATOMOS_SECRET_STORE_TEST_ROLE";

    /// The limit a person's processes share: systemd's default, 8 MiB.
    const PERSON_S_LIMIT: &str = "8388608";

    /// A store at its bounds -- every item it may hold, each secret longer
    /// than a kilobyte, which secret memory would give a page of its own --
    /// is kept, opened again, and has every item's secret opened and
    /// changed, one at a time, in a process held to the memory-lock limit
    /// a person's processes share: what would take forty megabytes of
    /// secret memory held at once takes a few pages. Technique: boundary
    /// (the bounds), in a child under `prlimit`; the oracle is the child's
    /// end and what it says.
    #[test]
    fn a_store_at_its_bounds_is_served_within_the_memory_lock_limit() {
        if std::env::var_os(ROLE).is_some() {
            served_at_the_bounds();
            return;
        }
        let ran = atomos_testkit::run::command("prlimit")
            .arg(format!("--memlock={PERSON_S_LIMIT}:{PERSON_S_LIMIT}"))
            .arg(std::env::current_exe().expect("this program"))
            .args([
                "--exact",
                "store::tests::a_store_at_its_bounds_is_served_within_the_memory_lock_limit",
                "--nocapture",
            ])
            .env(ROLE, "child")
            .output()
            .expect("started");
        assert!(ran.status.success(), "{ran:?}");
        assert!(
            String::from_utf8_lossy(&ran.stdout).contains("1 passed"),
            "{ran:?}"
        );
    }

    /// The child's part: the store at its bounds kept, opened and served.
    fn served_at_the_bounds() {
        let limits = std::fs::read_to_string("/proc/self/limits").expect("the limits");
        assert!(
            limits
                .lines()
                .any(|line| line.starts_with("Max locked memory")
                    && line.split_whitespace().nth(3) == Some(PERSON_S_LIMIT)),
            "{limits}"
        );
        let key = key(3);
        let mut store = Store::first(0);
        let mut login = Collection::new("Login".to_owned(), 0);
        login.next = u32::try_from(super::MOST_ITEMS + 1).expect("few");
        for number in 1..login.next {
            login.items.insert(
                number,
                Item {
                    label: String::new(),
                    attributes: BTreeMap::new(),
                    secret: Sealed::new(&key, &[7; 2048]).expect("sealed"),
                    content_type: String::new(),
                    created: 0,
                    modified: 0,
                },
            );
        }
        store.collections.insert("login".to_owned(), login);
        let dir = tempfile::tempdir().expect("a directory");
        keep(&store.bytes(), dir.path(), &key).expect("kept");
        let mut opened = Store::open(dir.path(), &key).expect("opened");
        assert_eq!(opened.items(), super::MOST_ITEMS);
        for item in opened
            .collections
            .get_mut("login")
            .expect("the login")
            .items
            .values_mut()
        {
            let secret = item.secret.opened(&key).expect("opened");
            assert_eq!(secret.expose_secret(), [7; 2048]);
            item.secret = Sealed::new(&key, &[8; 2048]).expect("sealed");
        }
        keep(&opened.bytes(), dir.path(), &key).expect("kept again");
        assert!(same(
            &Store::open(dir.path(), &key).expect("opened again"),
            &opened
        ));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever bytes come, a store is read whole or refused, never
        /// half read, and what is read writes back as the very bytes.
        #[test]
        fn any_bytes_are_a_store_or_refused(raw in proptest::collection::vec(any::<u8>(), 0..512)) {
            if let Ok(store) = Store::read(&raw) {
                prop_assert!(store.bytes() == raw);
            }
        }

        /// A store written and changed in one byte reads as another store
        /// or none, and never panics.
        #[test]
        fn a_store_changed_in_one_byte_reads_or_is_refused(at in any::<usize>(), byte in any::<u8>()) {
            let written = full().bytes();
            let mut changed = written.clone();
            let at = at % changed.len();
            changed[at] = byte;
            if let Ok(store) = Store::read(&changed) {
                prop_assert!(store.bytes() == changed);
            }
        }
    }
}
