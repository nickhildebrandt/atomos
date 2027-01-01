// SPDX-License-Identifier: Apache-2.0

//! dconf, read as GLib's dconf engine reads it for every program of the
//! person: the profile that lists the databases, the databases themselves,
//! and a key's value by dconf's rules of precedence and locks.
//!
//! **The standard** is dconf's own engine (`engine/dconf-engine.c`,
//! `dconf-engine-profile.c`), since the portal must answer what an
//! unconfined program of the same person reads through GSettings -- a
//! setting that differs between a confined app and the rest of the desktop
//! is a fault the person sees.
//!
//! - **The profile** is the first of: the mandatory one an administrator
//!   lays at `/run/dconf/user/<uid>`; the one `DCONF_PROFILE` names, a path
//!   or a name under `/etc/dconf/profile/` and then each data directory's
//!   `dconf/profile/`; the runtime one, `$XDG_RUNTIME_DIR/dconf.profile`;
//!   the profile `user` in those directories; and where none is, the
//!   profile of one line, `user-db:user`. A profile `DCONF_PROFILE` names
//!   that is not there is dconf's null profile: no database at all.
//! - **A database** is a GVDB file ([`crate::gvdb`]): `user-db:<name>` is
//!   the person's, `$XDG_CONFIG_HOME/dconf/<name>`, which dconf's service
//!   writes when it is the first; `system-db:<name>` is
//!   `/etc/dconf/db/<name>`, the administrator's, whose table `.locks`
//!   names the keys it locks. A database whose file is not there holds
//!   nothing and stays in its place, as dconf keeps it. So does one that
//!   cannot be read, is larger than [`LARGEST`] or is damaged -- its lock
//!   table included --, each apart: the others are read whole, and why
//!   each is empty is said, the database named by the profile's line for
//!   it (`user-db:user`), never by its path ([`File`]). dconf reads a
//!   database it cannot open so; one that opens but is damaged inside,
//!   dconf still reads in part, where this reads none of it rather than
//!   guess which values hold.
//! - **A key's value** is the first database's that has it, unless a
//!   database after the first locks it: then the value is the first one
//!   found from that database on. A lock in the first database counts for
//!   nothing.
//!
//! **What is not read.** `service-db:` (a database dconf's service keeps,
//! for a home on NFS) and `file-db:` (a file an administrator names) are
//! dconf's rarer kinds, which an atomos image does not write: a profile
//! with one is refused as [`Error::Unsupported`], and the portal then
//! answers from the schemas' defaults alone and says so, rather than from
//! some of the person's databases.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use atomos_dbus::marshalling::Endianness;

use crate::gvdb;

/// The most bytes a profile or a database may have: far beyond any
/// person's (a desktop's user database is some tens of kilobytes), and a
/// bound on what a file costs to read.
pub const LARGEST: u64 = 16 << 20;

atomos_error::error! {
    /// Why the person's settings could not be read. A file is named as dconf
    /// names it, never by a path below the person's home, which the journal
    /// does not hold (CONTRIBUTING §12d): see [`File`].
    #[derive(Debug)]
    pub enum Error {
        /// A source of a kind dconf has and the portal does not read.
        #[error("the dconf profile names {0:?}, a kind of database the portal does not read")]
        Unsupported(String),
        /// A database's name that is no file's name.
        #[error("the dconf profile names the database {0:?}, which is no file's name")]
        Name(String),
        /// A file that could not be read.
        #[error("{file} could not be read")]
        Unreadable {
            /// The file.
            file: File,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// A file larger than [`LARGEST`].
        #[error("{file} is larger than a dconf file is")]
        TooLarge {
            /// The file.
            file: File,
        },
        /// A database that is no GVDB file.
        #[error("the dconf database {database} is damaged")]
        Damaged {
            /// The database, by its source.
            database: Source,
            /// Why.
            #[source]
            source: gvdb::Error,
        },
    }
}

/// A file of dconf's, as an error names it: a profile the system lays by
/// its path, the profile `DCONF_PROFILE` names by a path -- which may be
/// one below the person's home -- by the variable, and a database by its
/// source as the profile writes it (`user-db:user`), never by its path: the
/// person's is below their home.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum File {
    /// A profile under the system's places -- the mandatory ones, `/etc`'s,
    /// the data directories' or the runtime one -- by its path.
    Profile(PathBuf),
    /// The profile `DCONF_PROFILE` names by a path.
    Named,
    /// A database, by its source.
    Database(Source),
}

impl std::fmt::Display for File {
    /// `the dconf profile <path>`, `the dconf profile DCONF_PROFILE names`
    /// or `the dconf database <source>`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Profile(path) => write!(formatter, "the dconf profile {}", path.display()),
            Self::Named => formatter.write_str("the dconf profile DCONF_PROFILE names"),
            Self::Database(source) => write!(formatter, "the dconf database {source}"),
        }
    }
}

/// One database a profile lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// `user-db:<name>`: the person's own.
    User(String),
    /// `system-db:<name>`: the administrator's.
    System(String),
}

impl std::fmt::Display for Source {
    /// The line a profile lists it by: `user-db:<name>`, `system-db:<name>`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::User(name) => write!(formatter, "user-db:{name}"),
            Self::System(name) => write!(formatter, "system-db:{name}"),
        }
    }
}

/// A dconf profile: its databases, the first the most important.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Profile {
    /// The databases, in the order of their precedence.
    pub sources: Vec<Source>,
}

impl Profile {
    /// The profile of a machine that lays none: `user-db:user`.
    #[must_use]
    pub fn standard() -> Self {
        Self {
            sources: vec![Source::User("user".to_owned())],
        }
    }

    /// Reads a profile's text, as dconf does: a `#` begins a comment, each
    /// line is trimmed of blanks, and a line that names no database --
    /// empty, or of no kind dconf knows -- is passed over.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a `service-db:` or `file-db:` line, and
    /// [`Error::Name`] for a database whose name is no file's name.
    pub fn read(text: &str) -> Result<Self, Error> {
        let mut sources = Vec::new();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or_default().trim();
            let source = if let Some(name) = line.strip_prefix("user-db:") {
                Source::User(file_name(name)?)
            } else if let Some(name) = line.strip_prefix("system-db:") {
                Source::System(file_name(name)?)
            } else if line.starts_with("service-db:") || line.starts_with("file-db:") {
                return Err(Error::Unsupported(line.to_owned()));
            } else {
                continue;
            };
            sources.push(source);
        }
        Ok(Self { sources })
    }
}

/// `name`, where it is one file's name in a directory.
fn file_name(name: &str) -> Result<String, Error> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
        return Err(Error::Name(name.to_owned()));
    }
    Ok(name.to_owned())
}

/// Where dconf's files are, as the person's session has them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The person's user.
    pub uid: u32,
    /// `DCONF_PROFILE`, where it is set.
    pub named: Option<String>,
    /// The administrator's mandatory profiles, `/run/dconf/user`.
    pub mandatory: PathBuf,
    /// The administrator's dconf, `/etc/dconf`: its profiles and its
    /// databases.
    pub system: PathBuf,
    /// `$XDG_DATA_DIRS`, where more profiles are.
    pub data: Vec<PathBuf>,
    /// `$XDG_RUNTIME_DIR`, where it is set.
    pub runtime: Option<PathBuf>,
    /// `$XDG_CONFIG_HOME`: the person's databases are under its `dconf/`.
    pub config: PathBuf,
}

impl Places {
    /// The profile that applies, as dconf finds it.
    ///
    /// # Errors
    ///
    /// [`Error`] for a profile that could not be read, or that
    /// [`Profile::read`] refuses.
    pub fn profile(&self) -> Result<Profile, Error> {
        let mandatory = self.mandatory.join(self.uid.to_string());
        if let Some(text) = profile_text(&mandatory)? {
            return Profile::read(&text);
        }
        if let Some(named) = &self.named {
            let text = if named.starts_with('/') {
                optional(Path::new(named), &File::Named)?
            } else {
                self.named_profile(named)?
            };
            // A profile asked for and not there is dconf's null profile.
            return text.map_or_else(|| Ok(Profile::default()), |text| Profile::read(&text));
        }
        if let Some(runtime) = &self.runtime
            && let Some(text) = profile_text(&runtime.join("dconf.profile"))?
        {
            return Profile::read(&text);
        }
        match self.named_profile("user")? {
            Some(text) => Profile::read(&text),
            None => Ok(Profile::standard()),
        }
    }

    /// The text of the profile `name` under `/etc/dconf/profile/`, or else
    /// under the first data directory that has it.
    fn named_profile(&self, name: &str) -> Result<Option<String>, Error> {
        let name = file_name(name)?;
        let places = std::iter::once(self.system.join("profile"))
            .chain(self.data.iter().map(|data| data.join("dconf/profile")));
        for directory in places {
            if let Some(text) = profile_text(&directory.join(&name))? {
                return Ok(Some(text));
            }
        }
        Ok(None)
    }

    /// The file of `source`.
    #[must_use]
    pub fn database(&self, source: &Source) -> PathBuf {
        match source {
            Source::User(name) => self.config.join("dconf").join(name),
            Source::System(name) => self.system.join("db").join(name),
        }
    }
}

/// The text of the profile the system lays at `path`, named by it: `None`
/// where there is none.
fn profile_text(path: &Path) -> Result<Option<String>, Error> {
    optional(path, &File::Profile(path.to_owned()))
}

/// The text of the file at `path`, an error naming it `file`: `None` where
/// there is none.
fn optional(path: &Path, file: &File) -> Result<Option<String>, Error> {
    bytes(path, file)?
        .map(|bytes| {
            String::from_utf8(bytes).map_err(|error| Error::Unreadable {
                file: file.clone(),
                source: std::io::Error::new(std::io::ErrorKind::InvalidData, error),
            })
        })
        .transpose()
}

/// The bytes of the file at `path`, at most [`LARGEST`], an error naming
/// it `file`: `None` where there is none.
fn bytes(path: &Path, file: &File) -> Result<Option<Vec<u8>>, Error> {
    use std::io::Read as _;
    let opened = match std::fs::File::open(path) {
        Ok(opened) => opened,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(Error::Unreadable {
                file: file.clone(),
                source,
            });
        }
    };
    let mut read = Vec::new();
    opened
        .take(LARGEST + 1)
        .read_to_end(&mut read)
        .map_err(|source| Error::Unreadable {
            file: file.clone(),
            source,
        })?;
    if read.len() as u64 > LARGEST {
        return Err(Error::TooLarge { file: file.clone() });
    }
    Ok(Some(read))
}

/// One database, read: its values' bytes by key, the keys it locks, and
/// the byte order of its values.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Database {
    values: BTreeMap<String, Vec<u8>>,
    locks: BTreeSet<String>,
    endianness: Option<Endianness>,
}

/// The person's databases as the profile lists them, read at one moment.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Databases {
    databases: Vec<Database>,
}

impl Database {
    /// The database of `source`, at `path`: empty where there is none.
    fn read(path: &Path, source: &Source) -> Result<Self, Error> {
        let mut database = Self::default();
        let Some(bytes) = bytes(path, &File::Database(source.clone()))? else {
            return Ok(database);
        };
        let damaged = |why| Error::Damaged {
            database: source.clone(),
            source: why,
        };
        let table = gvdb::read(&bytes).map_err(damaged)?;
        database.endianness = Some(table.endianness());
        for name in table.values() {
            if let Some(value) = table.value(name) {
                database.values.insert(name.to_owned(), value.to_vec());
            }
        }
        if let Some(locks) = table.table(".locks") {
            database.locks = locks
                .map_err(damaged)?
                .values()
                .map(str::to_owned)
                .collect();
        }
        Ok(database)
    }
}

impl Databases {
    /// The databases `profile` lists, under `places`, read now; and why
    /// each that holds nothing for it does -- one that could not be read,
    /// is too large or is damaged keeps its place empty, the others read
    /// whole, as dconf reads them.
    #[must_use]
    pub fn read(profile: &Profile, places: &Places) -> (Self, Vec<Error>) {
        let mut unread = Vec::new();
        let databases = profile
            .sources
            .iter()
            .map(|source| {
                Database::read(&places.database(source), source).unwrap_or_else(|error| {
                    unread.push(error);
                    Database::default()
                })
            })
            .collect();
        (Self { databases }, unread)
    }

    /// The bytes of `key`'s value and their byte order, by dconf's rules:
    /// `None` where no database has it, or a lock hides the person's and
    /// the locking databases have none.
    #[must_use]
    pub fn value(&self, key: &str) -> Option<(&[u8], Endianness)> {
        // The last database that locks the key, but the first, as
        // `dconf_engine_read` looks for it from the end.
        let locked = self
            .databases
            .iter()
            .enumerate()
            .skip(1)
            .rfind(|(_, database)| database.locks.contains(key))
            .map(|(index, _)| index);
        // Without a lock the first database that has the key answers;
        // with one, the first from the last locking database on.
        self.databases[locked.unwrap_or(0)..]
            .iter()
            .find_map(|database| {
                database
                    .values
                    .get(key)
                    .zip(database.endianness)
                    .map(|(value, endianness)| (value.as_slice(), endianness))
            })
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_dbus::marshalling::Endianness;
    use atomos_error::said;
    use proptest::prelude::*;

    use super::{Databases, Error, File, Places, Profile, Source};
    use crate::gvdb::tests::{Entry, file};

    /// Places under `root`, for user 1000.
    fn places(root: &Path) -> Places {
        Places {
            uid: 1000,
            named: None,
            mandatory: root.join("run/dconf/user"),
            system: root.join("etc/dconf"),
            data: vec![root.join("usr/local/share"), root.join("usr/share")],
            runtime: Some(root.join("run/user/1000")),
            config: root.join("home/.config"),
        }
    }

    /// Writes `text` to `path`, making its directory.
    fn write(path: &Path, text: impl AsRef<[u8]>) {
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }

    #[test]
    fn a_profile_lists_its_databases_and_passes_over_the_rest() {
        let profile = Profile::read(
            "# the person's, then the site's\n  user-db:user  \n\nsystem-db:local # locks\nnonsense\n",
        )
        .expect("a profile");
        assert_eq!(
            profile.sources,
            [
                Source::User("user".to_owned()),
                Source::System("local".to_owned())
            ]
        );
        assert!(matches!(
            Profile::read("service-db:keyfile/user"),
            Err(Error::Unsupported(line)) if line == "service-db:keyfile/user"
        ));
        assert!(matches!(
            Profile::read("file-db:/x"),
            Err(Error::Unsupported(_))
        ));
        for name in ["", ".", "..", "a/b"] {
            assert!(matches!(
                Profile::read(&format!("system-db:{name}")),
                Err(Error::Name(refused)) if refused == name
            ));
        }
    }

    #[test]
    fn the_profile_that_applies_is_found_in_dconf_s_order() {
        let root = tempfile::tempdir().expect("a directory");
        let mut places = places(root.path());
        // None anywhere: the standard one.
        assert_eq!(places.profile().expect("found"), Profile::standard());
        // A data directory's, then /etc's, then the runtime one, then the
        // mandatory one, each before the last.
        write(
            &root.path().join("usr/share/dconf/profile/user"),
            "system-db:data",
        );
        assert_eq!(
            places.profile().expect("found").sources,
            [Source::System("data".to_owned())]
        );
        write(&root.path().join("etc/dconf/profile/user"), "system-db:etc");
        assert_eq!(
            places.profile().expect("found").sources,
            [Source::System("etc".to_owned())]
        );
        write(
            &root.path().join("run/user/1000/dconf.profile"),
            "system-db:runtime",
        );
        assert_eq!(
            places.profile().expect("found").sources,
            [Source::System("runtime".to_owned())]
        );
        places.named = Some("other".to_owned());
        // Named and not there: no database at all.
        assert_eq!(places.profile().expect("found"), Profile::default());
        write(
            &root.path().join("usr/share/dconf/profile/other"),
            "system-db:named",
        );
        assert_eq!(
            places.profile().expect("found").sources,
            [Source::System("named".to_owned())]
        );
        let absolute = root.path().join("elsewhere");
        write(&absolute, "system-db:absolute");
        places.named = Some(absolute.display().to_string());
        assert_eq!(
            places.profile().expect("found").sources,
            [Source::System("absolute".to_owned())]
        );
        places.named = Some("../escape".to_owned());
        assert!(matches!(places.profile(), Err(Error::Name(_))));
        write(
            &root.path().join("run/dconf/user/1000"),
            "system-db:mandatory",
        );
        assert_eq!(
            places.profile().expect("found").sources,
            [Source::System("mandatory".to_owned())]
        );
        write(&root.path().join("run/dconf/user/1000"), b"\xff");
        assert!(matches!(places.profile(), Err(Error::Unreadable { .. })));
    }

    #[test]
    fn a_runtime_directory_unset_is_passed_over() {
        let root = tempfile::tempdir().expect("a directory");
        let mut places = places(root.path());
        places.runtime = None;
        assert_eq!(places.profile().expect("found"), Profile::standard());
    }

    /// The databases `profile` lists under `places`, every one of them read.
    fn read_whole(profile: &Profile, places: &Places) -> Databases {
        let (databases, unread) = Databases::read(profile, places);
        let told: Vec<String> = unread.iter().map(|error| said(error)).collect();
        assert!(told.is_empty(), "{told:?}");
        databases
    }

    /// The one database of `profile` under `places` that does not read,
    /// the others read: why.
    fn unread(profile: &Profile, places: &Places) -> (Databases, Error) {
        let (databases, mut unread) = Databases::read(profile, places);
        let told: Vec<String> = unread.iter().map(|error| said(error)).collect();
        assert_eq!(told.len(), 1, "{told:?}");
        (databases, unread.remove(0))
    }

    /// A database of `values` -- a key and its variant's bytes -- and
    /// `locks`, written where `source` is.
    fn database(places: &Places, source: &Source, values: &[(&str, &[u8])], locks: &[&str]) {
        let mut entries: Vec<Entry<'_>> = values
            .iter()
            .map(|(key, value)| Entry::Value(key, value))
            .collect();
        if !locks.is_empty() {
            let locked = locks.iter().map(|key| Entry::Value(key, b"")).collect();
            entries.push(Entry::Table(".locks", locked));
        }
        write(&places.database(source), file(&entries, *b"GVariant"));
    }

    #[test]
    fn a_lock_after_the_first_database_hides_the_values_before_it() {
        let root = tempfile::tempdir().expect("a directory");
        let places = places(root.path());
        let profile =
            Profile::read("user-db:user\nsystem-db:site\nsystem-db:vendor").expect("a profile");
        let user = Source::User("user".to_owned());
        let site = Source::System("site".to_owned());
        let vendor = Source::System("vendor".to_owned());
        database(
            &places,
            &user,
            &[("/a", b"\x01\0b"), ("/b", b"\x01\0b")],
            &["/b"],
        );
        database(
            &places,
            &site,
            &[("/c", b"\x01\0b"), ("/d", b"\x01\0b")],
            &["/a", "/c", "/d"],
        );
        database(
            &places,
            &vendor,
            &[("/a", b"\0\0b"), ("/d", b"\0\0b")],
            &["/d"],
        );
        let databases = read_whole(&profile, &places);
        // Locked by the site, which has no value: the vendor's.
        assert_eq!(
            databases.value("/a"),
            Some((&b"\0\0b"[..], Endianness::Little))
        );
        // A lock in the person's own database counts for nothing.
        assert_eq!(
            databases.value("/b"),
            Some((&b"\x01\0b"[..], Endianness::Little))
        );
        assert_eq!(
            databases.value("/c"),
            Some((&b"\x01\0b"[..], Endianness::Little))
        );
        // Locked by two: the last decides, as dconf decides.
        assert_eq!(
            databases.value("/d"),
            Some((&b"\0\0b"[..], Endianness::Little))
        );
    }

    #[test]
    fn a_database_whose_lock_table_is_damaged_holds_nothing_and_the_others_are_read() {
        let root = tempfile::tempdir().expect("a directory");
        let places = places(root.path());
        let user = Source::User("user".to_owned());
        let site = Source::System("site".to_owned());
        database(&places, &user, &[("/a", b"\x01\0b")], &[]);
        // A table whose pointer runs past the file's end.
        let mut bytes = file(&[Entry::Raw(".locks", u32::MAX, b'H', b"")], *b"GVariant");
        let at = 24 + 12 + 20;
        bytes[at..at + 4].copy_from_slice(&9999_u32.to_le_bytes());
        write(&places.database(&site), bytes);
        let profile = Profile::read("user-db:user\nsystem-db:site").expect("a profile");
        let (databases, error) = unread(&profile, &places);
        assert!(
            matches!(&error, Error::Damaged { database, .. } if *database == site),
            "{}",
            said(&error)
        );
        assert_eq!(
            databases.value("/a"),
            Some((&b"\x01\0b"[..], Endianness::Little))
        );
    }

    #[test]
    fn the_first_database_that_has_a_key_answers_it() {
        let root = tempfile::tempdir().expect("a directory");
        let places = places(root.path());
        let profile = Profile::read("user-db:user\nsystem-db:site").expect("a profile");
        let user = Source::User("user".to_owned());
        let site = Source::System("site".to_owned());
        database(&places, &user, &[("/a", b"\x01\0b")], &[]);
        database(&places, &site, &[("/a", b"\0\0b"), ("/b", b"\0\0b")], &[]);
        let databases = read_whole(&profile, &places);
        assert_eq!(
            databases.value("/a"),
            Some((&b"\x01\0b"[..], Endianness::Little))
        );
        assert_eq!(
            databases.value("/b"),
            Some((&b"\0\0b"[..], Endianness::Little))
        );
        assert_eq!(databases.value("/c"), None);
    }

    #[test]
    fn a_database_that_is_not_there_holds_nothing() {
        let root = tempfile::tempdir().expect("a directory");
        let places = places(root.path());
        let databases = read_whole(&Profile::standard(), &places);
        assert_eq!(databases.value("/a"), None);
    }

    #[test]
    fn a_damaged_or_unreadable_database_holds_nothing_and_keeps_its_place() {
        let root = tempfile::tempdir().expect("a directory");
        let places = places(root.path());
        let profile = Profile::read("user-db:user\nsystem-db:site").expect("a profile");
        let user = Source::User("user".to_owned());
        let site = Source::System("site".to_owned());
        // The site's value of a key it locks, and one it does not.
        database(
            &places,
            &site,
            &[("/locked", b"\0\0b"), ("/free", b"\0\0b")],
            &["/locked"],
        );
        write(&places.database(&user), "not a database");
        let (databases, error) = unread(&profile, &places);
        assert!(matches!(error, Error::Damaged { .. }), "{}", said(&error));
        // The site's values and its lock are kept.
        assert_eq!(
            databases.value("/locked"),
            Some((&b"\0\0b"[..], Endianness::Little))
        );
        assert_eq!(
            databases.value("/free"),
            Some((&b"\0\0b"[..], Endianness::Little))
        );
        std::fs::remove_file(places.database(&user)).expect("removed");
        std::fs::create_dir_all(places.database(&user)).expect("a directory in its place");
        let (databases, error) = unread(&profile, &places);
        assert!(
            matches!(error, Error::Unreadable { .. }),
            "{}",
            said(&error)
        );
        assert!(databases.value("/free").is_some());
        // A database below a file, which no directory holds.
        let mut below = places.clone();
        below.config = root.path().join("plain");
        write(&below.config, "a file");
        let (databases, error) = unread(&profile, &below);
        assert!(
            matches!(&error, Error::Unreadable { file: File::Database(database), .. } if *database == user),
            "{}",
            said(&error)
        );
        assert!(databases.value("/locked").is_some());
    }

    #[test]
    fn a_database_larger_than_any_dconf_writes_is_refused() {
        let root = tempfile::tempdir().expect("a directory");
        let places = places(root.path());
        let path = places.database(&Source::User("user".to_owned()));
        write(&path, "");
        // Sparse: no byte of it is written.
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("opened");
        file.set_len(super::LARGEST + 1).expect("lengthened");
        let (databases, error) = unread(&Profile::standard(), &places);
        assert!(
            matches!(&error, Error::TooLarge { file: File::Database(Source::User(name)) } if name == "user"),
            "{}",
            said(&error)
        );
        assert_eq!(databases.value("/a"), None);
    }

    /// Verifies: REQ-SEC-250. Technique: partition -- a system profile, the
    /// profile `DCONF_PROFILE` names by a path, and the person's and the
    /// site's databases, each unreadable, too large or damaged. Oracle: the
    /// journal's content rule (CONTRIBUTING §12d): a database is named by
    /// the profile's line for it and the named profile by the variable,
    /// never by a path below the person's home; a system profile by its
    /// path.
    #[test]
    fn a_dconf_file_is_named_by_what_it_is_never_by_a_path_below_the_home() {
        let root = tempfile::tempdir().expect("a directory");
        let mut places = places(root.path());
        let mandatory = root.path().join("run/dconf/user/1000");
        write(&mandatory, b"\xff");
        let error = places.profile().expect_err("unreadable");
        assert_eq!(
            error.to_string(),
            format!(
                "the dconf profile {} could not be read",
                mandatory.display()
            )
        );
        std::fs::remove_file(&mandatory).expect("removed");
        // A directory where the named profile's file is: opened, not read.
        let named = root.path().join("home/profile");
        std::fs::create_dir_all(&named).expect("a directory in its place");
        places.named = Some(named.display().to_string());
        let error = places.profile().expect_err("unreadable");
        assert_eq!(
            error.to_string(),
            "the dconf profile DCONF_PROFILE names could not be read"
        );
        let profile = Profile::read("user-db:user\nsystem-db:site").expect("a profile");
        let user = places.database(&Source::User("user".to_owned()));
        std::fs::create_dir_all(&user).expect("a directory in its place");
        write(
            &places.database(&Source::System("site".to_owned())),
            "not a database",
        );
        let (_, errors) = Databases::read(&profile, &places);
        let told: Vec<String> = errors.iter().map(ToString::to_string).collect();
        assert_eq!(
            told,
            [
                "the dconf database user-db:user could not be read",
                "the dconf database system-db:site is damaged"
            ]
        );
        std::fs::remove_dir(&user).expect("removed");
        write(&user, "");
        std::fs::OpenOptions::new()
            .write(true)
            .open(&user)
            .expect("opened")
            .set_len(super::LARGEST + 1)
            .expect("lengthened");
        let (_, error) = unread(&Profile::standard(), &places);
        assert_eq!(
            error.to_string(),
            "the dconf database user-db:user is larger than a dconf file is"
        );
    }

    #[test]
    fn a_value_whose_bytes_leave_the_file_is_passed_over() {
        let root = tempfile::tempdir().expect("a directory");
        let places = places(root.path());
        let bytes = file(
            &[Entry::Dangling("/a"), Entry::Value("/b", b"\0\0b")],
            *b"GVariant",
        );
        write(&places.database(&Source::User("user".to_owned())), bytes);
        let databases = read_whole(&Profile::standard(), &places);
        assert_eq!(databases.value("/a"), None);
        assert_eq!(
            databases.value("/b"),
            Some((&b"\0\0b"[..], Endianness::Little))
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_profile_s_databases_read_back_in_order(
            sources in proptest::collection::vec(("user|system", "[a-z0-9.-]{1,12}"), 0..8)
        ) {
            prop_assume!(sources.iter().all(|(_, name)| name != "." && name != ".."));
            let text: String =
                sources.iter().map(|(kind, name)| format!("{kind}-db:{name} # a comment")).collect::<Vec<_>>().join("\n");
            let expected: Vec<Source> = sources
                .iter()
                .map(|(kind, name)| match kind.as_str() {
                    "user" => Source::User(name.clone()),
                    _ => Source::System(name.clone()),
                })
                .collect();
            prop_assert_eq!(Profile::read(&text).expect("a profile").sources, expected);
        }

        #[test]
        fn arbitrary_text_reads_or_is_refused_never_a_panic(text in "\\PC{0,200}") {
            if let Ok(profile) = Profile::read(&text) {
                for source in profile.sources {
                    let (Source::User(name) | Source::System(name)) = source;
                    prop_assert!(!name.is_empty() && !name.contains('/'));
                }
            }
        }
    }
}
