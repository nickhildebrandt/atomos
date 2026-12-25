// SPDX-License-Identifier: Apache-2.0

//! The person's secrets: their collections, each item's label, attributes,
//! secret and times, the aliases that name collections, and the secret of
//! each confined app the Secret portal asked for -- in memory as the
//! provider serves them, and on disk as one file sealed under the key the
//! session unlocks ([`crate::unlock`]).
//!
//! **The file** is a line that says what it is, then the store's bytes
//! sealed by atomos's own seal (AES-256-GCM-SIV, `atomos_cryptography::seal`),
//! bound to that line. It is written whole, to a file beside it that is
//! then renamed over it, each synced: a store is the one it was or the one
//! it became, never half of either.
//!
//! **The bytes inside** are the provider's own, read by [`Store::read`]
//! and written by [`Store::bytes`]: every number little-endian, a text or a
//! secret its length as four bytes and then itself,
//!
//! ```text
//! collections:  u32, then each: id, label, created u64, modified u64,
//!               next u32, items u32, then each item:
//!                 number u32, label, content type, created u64,
//!                 modified u64, attributes u32 and each name and value,
//!                 secret
//! aliases:      u32, then each: name, collection id
//! apps:         u32, then each: app id, secret
//! ```
//!
//! A format of the provider's own rather than one of a codec's, because a
//! secret is written straight into the buffer the seal reads, made big
//! enough first, and wiped when it goes: no value of a general codec --
//! D-Bus's holds every byte of an array as a value of its own -- holds a
//! copy. The reader is held to every input by property tests and the afl
//! target `read_secret_store`: what the seal opened was written by this
//! provider, and anything else is refused, never half read.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use atomos_cryptography::seal;
use atomos_secret::{Bytes, Key, SecretBox, bytes};

/// What the file's first line says, and what its seal is bound to.
pub const MAGIC: &[u8] = b"atomos secret store\n";

/// The file the store is kept in, in the provider's directory.
pub const FILE: &str = "secrets";

/// The file a new store is written to before it is renamed over [`FILE`].
const WRITING: &str = "secrets.new";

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

/// The collection a store begins with, which the alias `default` names: a
/// person's login keyring, as gnome-keyring names it.
pub const LOGIN: &str = "login";

/// The alias libsecret stores into where an app names no collection.
pub const DEFAULT: &str = "default";

/// Why a store's bytes, or its file, are not a store.
#[derive(Debug, thiserror::Error)]
pub enum Error {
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
    /// The file is not a store's: its first line is not [`MAGIC`].
    #[error("{} is no secret store of the provider's", path.display())]
    Foreign {
        /// The file.
        path: PathBuf,
    },
    /// The file's seal did not open: another key, or bytes changed.
    #[error("{} did not open under the session's key: another key sealed it, or it was changed", path.display())]
    Shut {
        /// The file.
        path: PathBuf,
    },
    /// The file could not be read or written.
    #[error("{} could not be {doing}", path.display())]
    File {
        /// What was being done: `read`, `written`.
        doing: &'static str,
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The store could not be sealed.
    #[error("the store could not be sealed")]
    Unsealed(#[source] seal::Error),
}

/// One secret of the person's, with what describes it.
#[derive(Debug)]
pub struct Item {
    /// What the person reads it as.
    pub label: String,
    /// What finds it: names and values, which are no secret.
    pub attributes: BTreeMap<String, String>,
    /// The secret.
    pub secret: Bytes,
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
    /// Each confined app's secret, by its app id: never an item, so that
    /// no client of the API lists or reads it.
    pub apps: BTreeMap<String, Bytes>,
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

    /// The store's bytes, as [`Store::read`] reads them: written into a
    /// box made big enough first, which wipes them when it goes.
    #[must_use]
    pub fn bytes(&self) -> SecretBox<Vec<u8>> {
        let mut out = SecretBox::new(Box::new(Vec::with_capacity(self.length())));
        let writing = out.expose_secret_mut();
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
                field(writing, item.secret.expose_secret());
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
            field(writing, secret.expose_secret());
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
                        + field(item.secret.expose_secret().len())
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
                .map(|(app, secret)| field(app.len()) + field(secret.expose_secret().len()))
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

    /// The store kept in `directory`, opened under `key`: a person's first
    /// where there is none yet, made `now`.
    ///
    /// # Errors
    ///
    /// [`Error`]: a file that cannot be read, is not a store's, does not
    /// open under `key` or does not read.
    pub fn open(directory: &Path, key: &Key, now: u64) -> Result<Self, Error> {
        let path = directory.join(FILE);
        let file = match std::fs::read(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::first(now));
            }
            Err(source) => {
                return Err(Error::File {
                    doing: "read",
                    path,
                    source,
                });
            }
        };
        let Some(sealed) = file.strip_prefix(MAGIC) else {
            return Err(Error::Foreign { path });
        };
        let opened = seal::unseal(key, sealed, MAGIC).map_err(|_| Error::Shut { path })?;
        Self::read(opened.expose_secret())
    }
}

/// A store's `bytes` ([`Store::bytes`]) kept in `directory`, sealed under
/// `key`: written beside the file and renamed over it, each synced.
///
/// # Errors
///
/// [`Error::Unsealed`] where the seal failed, [`Error::File`] where a file
/// could not be written.
#[expect(
    clippy::disallowed_methods,
    reason = "a sealed collection is the person's alone at 0600"
)]
pub fn keep(bytes: &[u8], directory: &Path, key: &Key) -> Result<(), Error> {
    let sealed = seal::seal(key, bytes, MAGIC).map_err(Error::Unsealed)?;
    let writing = directory.join(WRITING);
    let written = |source| Error::File {
        doing: "written",
        path: writing.clone(),
        source,
    };
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&writing)
        .map_err(written)?;
    file.write_all(MAGIC).map_err(written)?;
    file.write_all(&sealed).map_err(written)?;
    file.sync_all().map_err(written)?;
    let path = directory.join(FILE);
    // The renaming lasts only once the directory holding it is synced.
    std::fs::rename(&writing, &path)
        .and_then(|()| std::fs::File::open(directory))
        .and_then(|kept| kept.sync_all())
        .map_err(|source| Error::File {
            doing: "written",
            path,
            source,
        })
}

/// `directory` made where it is not, the person's alone.
///
/// # Errors
///
/// What the kernel said where it could not be made.
#[expect(
    clippy::disallowed_methods,
    reason = "the store's directory is the person's alone at 0700"
)]
pub fn directory(directory: &Path) -> Result<(), std::io::Error> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)?;
    // One that was there already is made the person's alone too.
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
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

    /// A secret of at most [`LONGEST_SECRET`] bytes.
    fn secret(&mut self) -> Result<Bytes, Error> {
        let length = self.count("a secret's length", LONGEST_SECRET)?;
        Ok(bytes(self.take(length)?))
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

    use atomos_secret::{KEY, Key, SecretBox, bytes};
    use proptest::prelude::{any, prop_assert, proptest};

    use super::{
        APP_SECRET, Collection, Error, FILE, Item, LONGEST_NAME, MAGIC, Store, app_id, directory,
        keep, path_name,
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
                secret: bytes(b"a password"),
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
        store
            .apps
            .insert("org.example.App".to_owned(), bytes(&[9; APP_SECRET]));
        store
    }

    fn same(one: &Store, other: &Store) -> bool {
        one.bytes().expose_secret() == other.bytes().expose_secret()
    }

    #[test]
    fn a_store_reads_back_as_it_was_written_and_says_its_length() {
        for store in [Store::default(), Store::first(5), full()] {
            let written = store.bytes();
            assert_eq!(written.expose_secret().len(), store.length());
            let read = Store::read(written.expose_secret()).expect("read");
            assert!(same(&read, &store));
        }
        let store = full();
        assert_eq!(store.items(), 1);
        let item = &store.collections["login"].items[&1];
        assert_eq!(item.secret.expose_secret(), b"a password");
    }

    #[test]
    fn every_truncation_of_a_store_is_refused() {
        let written = full().bytes();
        let bytes = written.expose_secret();
        for length in 0..bytes.len() {
            assert!(Store::read(&bytes[..length]).is_err(), "{length}");
        }
        let mut longer = bytes.clone();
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
        super::field(&mut out, b"secret");
        out
    }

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
        super::field(&mut apps, &[1; 4]);
        let bad_app = with_ends(login.clone(), &apps);
        assert_eq!(
            Store::read(&bad_app).expect_err("refused").to_string(),
            "\"noapp\" is no app's id"
        );
        let mut apps = vec![0, 0, 0, 0];
        super::count(&mut apps, 2);
        for _ in 0..2 {
            super::text(&mut apps, "org.example.App");
            super::field(&mut apps, &[1; 4]);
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
        let at = secret.len() - 10;
        secret[at..at + 4].copy_from_slice(&(64 * 1024 + 1_u32).to_le_bytes());
        assert!(matches!(
            Store::read(&secret),
            Err(Error::Bound {
                what: "a secret's length",
                ..
            })
        ));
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
                        secret: bytes(b""),
                        content_type: String::new(),
                        created: 0,
                        modified: 0,
                    },
                );
            }
            store.collections.insert(format!("c{collection}"), items);
        }
        let said = Store::read(store.bytes().expose_secret())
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
    fn the_directory_is_the_person_s_alone_made_or_found() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("a directory");
        let mode = |place: &std::path::Path| {
            std::fs::metadata(place)
                .expect("there")
                .permissions()
                .mode()
                & 0o777
        };
        let deeper = dir.path().join("made/deeper");
        directory(&deeper).expect("made");
        assert_eq!(mode(&deeper), 0o700);
        let found = dir.path().join("found");
        std::fs::create_dir(&found).expect("made");
        atomos_testkit::mode::set(&found, 0o755).expect("opened to others");
        directory(&found).expect("taken");
        assert_eq!(mode(&found), 0o700);
    }

    #[test]
    fn a_store_is_kept_sealed_and_opens_under_its_key_alone() {
        let dir = tempfile::tempdir().expect("a directory");
        let place = dir.path().join("secrets");
        directory(&place).expect("made");
        // Nothing kept yet: a person's first.
        let first = Store::open(&place, &key(1), 42).expect("opened");
        assert!(same(&first, &Store::first(42)));
        let store = full();
        keep(store.bytes().expose_secret(), &place, &key(1)).expect("kept");
        let file = std::fs::read(place.join(FILE)).expect("read");
        assert!(file.starts_with(MAGIC));
        // The secret is nowhere in the file as it is.
        assert!(!file.windows(10).any(|window| window == b"a password"));
        assert!(same(
            &Store::open(&place, &key(1), 0).expect("opened"),
            &store
        ));
        let said = Store::open(&place, &key(2), 0)
            .expect_err("shut")
            .to_string();
        assert!(
            said.ends_with(
                "did not open under the session's key: another key sealed it, or it was changed"
            ),
            "{said}"
        );
        // Kept again, the file is replaced whole, and nothing is left beside it.
        keep(Store::first(1).bytes().expose_secret(), &place, &key(1)).expect("kept");
        let names: Vec<_> = std::fs::read_dir(&place)
            .expect("listed")
            .map(|entry| entry.expect("an entry").file_name())
            .collect();
        assert_eq!(names, ["secrets"]);
        std::fs::write(place.join(FILE), b"something else").expect("written");
        let said = Store::open(&place, &key(1), 0)
            .expect_err("foreign")
            .to_string();
        assert!(
            said.ends_with("is no secret store of the provider's"),
            "{said}"
        );
    }

    #[test]
    fn a_store_that_cannot_be_read_or_written_says_where() {
        let dir = tempfile::tempdir().expect("a directory");
        // A directory where the file would be.
        std::fs::create_dir(dir.path().join(FILE)).expect("made");
        let said = Store::open(dir.path(), &key(1), 0)
            .expect_err("unread")
            .to_string();
        assert!(said.ends_with("secrets could not be read"), "{said}");
        let missing = dir.path().join("missing");
        let said = keep(full().bytes().expose_secret(), &missing, &key(1))
            .expect_err("unwritten")
            .to_string();
        assert!(
            said.ends_with("missing/secrets.new could not be written"),
            "{said}"
        );
        // The new file written, but the rename refused: a directory in the way.
        std::fs::create_dir(dir.path().join(FILE).join("x")).expect("made");
        let said = keep(full().bytes().expose_secret(), dir.path(), &key(1))
            .expect_err("unwritten")
            .to_string();
        assert!(said.ends_with("/secrets could not be written"), "{said}");
    }

    proptest! {
        /// Whatever bytes come, a store is read whole or refused, never
        /// half read, and what is read writes back as the very bytes.
        #[test]
        fn any_bytes_are_a_store_or_refused(raw in proptest::collection::vec(any::<u8>(), 0..512)) {
            if let Ok(store) = Store::read(&raw) {
                prop_assert!(store.bytes().expose_secret() == &raw);
            }
        }

        /// A store written and changed in one byte reads as another store
        /// or none, and never panics.
        #[test]
        fn a_store_changed_in_one_byte_reads_or_is_refused(at in any::<usize>(), byte in any::<u8>()) {
            let written = full().bytes();
            let mut changed = written.expose_secret().clone();
            let at = at % changed.len();
            changed[at] = byte;
            if let Ok(store) = Store::read(&changed) {
                prop_assert!(store.bytes().expose_secret() == &changed);
            }
        }
    }
}
