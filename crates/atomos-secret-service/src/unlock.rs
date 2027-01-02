// SPDX-License-Identifier: Apache-2.0

//! The key the person's store is sealed under: what unlocks it with the
//! session (decision 0242).
//!
//! **What is decided** (amended 2026-12-24, decision 0316 point 4, roadmap
//! M6.36): the login daemon hands it over once the person logged in -- S,
//! a key of its own per person and machine, which the login daemon
//! unwraps with the person's password and the TPM beside the person's key
//! of roadmap M6.27, never derived from that key and never escrowed -- so
//! that the store opens with the session and with nothing else, and
//! nothing an administrator holds opens it. The provider asks for nothing itself:
//! no password prompt, which could not work with an automatic login or a
//! passkey, the reason the research gave against gnome-keyring's.
//!
//! **What stands in until then** -- the login daemon (roadmap M22.16) runs,
//! but hands over no key yet -- ([`kept`]), behind the same one function
//! the provider takes its key from: a random key made at the person's
//! first start, in a file of the person's own beside the store, read on
//! every later start.
//!
//! **Made once** (the owner's D-20261225-0413-3): the key and the person's
//! first store are made in one act, in an order whose every cut is told
//! apart from a loss -- the key laid whole under a name of its own
//! ([`FIRST`]), the first store sealed under it and written whole, never
//! over a store there ([`store::keep_first`]), and only then the key
//! written whole under its name, [`FILE`], and [`FIRST`] taken away -- each
//! key by the place's one write, the one replacement (CONTRIBUTING.md §5d
//! rule 52). So a later start reads
//!
//! | key | store | it is | and is |
//! | --- | --- | --- | --- |
//! | there | there | the person's | opened |
//! | not | not | the person's first start, or one cut before its store | made, both -- under [`FIRST`]'s key where it is there |
//! | not | there, opening under [`FIRST`]'s key | a first start cut before its key was named | that key named, opened |
//! | not | there, opening under none | a key lost | refused, [`Error::Unkeyed`]: shut |
//! | there | not | a store lost | refused, [`store::Error::Lost`]: said, and nothing served |
//!
//! It protects the store as much as the person's home
//! is protected at rest -- the encrypted home dataset where the machine
//! has one -- and no more: the seal then keeps a copied store from being
//! read without the key file, and a store changed outside the provider
//! from being taken for its own. When the login daemon hands the key
//! over, this file and the function go.

use std::ffi::OsStr;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use atomos_cryptography::policy::keys::KeyKind;
use atomos_cryptography::random;
use atomos_secret::{KEY, Key, SecretBox};
use atomos_syscall_process::kept::{Directory, Reader};
use atomos_syscall_process::replacement::{Attributes, Existing};

use crate::store::{self, Store};

/// What the name of a key a start is writing begins with until it takes
/// [`FILE`] or [`FIRST`]: the provider's own, so that the next start takes
/// away what a start a crash stopped left -- a whole copy of the person's
/// key, on a file system without unnamed files (a home on FUSE) -- and
/// nothing of others'.
pub const STAGING: &str = ".key-";

/// The file the stand-in's key is kept in, in the provider's directory.
pub const FILE: &str = "key";

/// The name a first start lays its key under before the person's first
/// store is written: its key written as [`FILE`] once the store is there,
/// and this name taken away, so that no key is ever named without its
/// store. A start that finds it takes its key, never lays another beside
/// it.
pub const FIRST: &str = "key.first";

atomos_error::error! {
    /// Why no key was had. The key's file is named by its role, never by its
    /// path, which is below the person's home and which the journal does not
    /// hold (CONTRIBUTING §12d).
    #[derive(Debug)]
    pub enum Error {
        /// The key's file could not be read or made.
        #[error("the store's key could not be {doing}")]
        File {
            /// `read` or `made`.
            doing: &'static str,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The key a first start laid before its store ([`FIRST`]) could not
        /// be read or taken away; named by its role, as [`Error::File`] is.
        #[error("the store's first key, laid before its store, could not be {doing}")]
        First {
            /// `read` or `taken away`.
            doing: &'static str,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The file is not a key: another length than a key's.
        #[error("the store's key is {length} bytes long, not a key's {KEY}")]
        Length {
            /// Its length.
            length: usize,
        },
        /// The file is readable or writable by others than the person: the
        /// key is no longer theirs alone, and is not used.
        #[error("the store's key has the mode {mode:o}: others than the person may reach it")]
        Exposed {
            /// Its permissions.
            mode: u32,
        },
        /// No randomness for the key's file's name.
        #[error(transparent)]
        Unrandom(#[from] random::Unavailable),
        /// No key could be made.
        #[error(transparent)]
        Unmade(#[from] random::Unmade),
        /// The store is there and no key opens it: its key is lost.
        #[error(
            "the secrets' store is there, and the key it was sealed under is not: it stays shut, and \
             no key is made beside it"
        )]
        Unkeyed,
        /// The store could not be had. Boxed: a store's change refused for a
        /// key not proven holds this error ([`store::Error::Unproven`]).
        #[error(transparent)]
        Store(Box<store::Error>),
    }
}

impl From<store::Error> for Error {
    fn from(error: store::Error) -> Self {
        Self::Store(Box::new(error))
    }
}

/// The store's key as a start has it ([`kept`]): made by the start, and
/// so on the disk, or found, read and checked -- which reading the store
/// needs no more than -- and proven on the disk only before the first
/// change sealed under it is kept ([`Kept::proven`]), so that a start on
/// a full home writes nothing (secretsroom) but the sweep of a stopped
/// start's staged copy, whose failure on a full home is
/// 03-startsonfullplace's, and nothing is sealed under a key that may not
/// be on the disk (assurance-r6-1).
#[derive(Debug)]
pub struct Kept {
    /// The key.
    key: Key,
    /// Whether this process knows it to be on the disk: it made it, or
    /// proved it since.
    proven: bool,
}

impl Kept {
    /// The key, to open the store with and to unseal what it holds.
    #[must_use]
    pub const fn key(&self) -> &Key {
        &self.key
    }

    /// The key, proven on the disk in `directory` first where this process
    /// has not proven it yet: its same bytes written over it whole by the
    /// one replacement, synced with the directory, once per process. A
    /// name found is no proof that it was synced -- a start before this one
    /// in the same boot may have named it and failed its directory's sync,
    /// and a sync answering none now proves nothing of that one
    /// (assurance-r6-1). The file holds the key, or the same key again, at
    /// every point of it.
    ///
    /// # Errors
    ///
    /// [`Error::File`] where the place could not be held alone or the key
    /// not written again -- on a full home, for want of room: nothing may
    /// be sealed under it then, and it is proven again at the next change.
    pub fn proven(&mut self, directory: &Directory) -> Result<&Key, Error> {
        if !self.proven {
            let _alone = directory.exclusive().map_err(failed("held alone"))?;
            proven(directory, &self.key)?;
            self.proven = true;
        }
        Ok(&self.key)
    }
}

/// The key kept in `place`, the provider's kept place at `directory`, and
/// the store sealed under it, both made there at the person's first start
/// ([module documentation](self)), `now` the first store's time: the
/// stand-in for the login daemon's hand-over.
///
/// A key made is laid whole as [`FIRST`]; the first store is sealed under
/// it and written whole beside it; and only then is the key written whole
/// as [`FILE`] by the place's one write, the one replacement
/// (CONTRIBUTING.md §5d rule 52), refusing a file there, and [`FIRST`]
/// taken away: a start that ends between -- a crash, a full disk -- leaves
/// no key file short of a key, and no key without its store. Nothing
/// replaces a key or a store that appeared meanwhile -- by another start
/// at once --, which is taken instead.
///
/// # Errors
///
/// [`Error`]: a file that cannot be read or made, or that is not a key; a
/// store there without its key ([`Error::Unkeyed`]), or a key there without
/// its store ([`store::Error::Lost`]). A file that is there is never
/// replaced by another key: a store sealed under it would be lost. Found, a
/// key is read, nothing is written, and it is proven before the first
/// change is kept ([`Kept::proven`]).
///
/// Each start holds the place alone while it reads or makes the key, and
/// first takes away what a start a crash stopped left under [`STAGING`]: a
/// copy of the person's key, which no later write would otherwise ever
/// take away; and, once the key named opened the store, what it left as
/// [`FIRST`].
pub fn kept(place: &Directory, directory: &Path, now: u64) -> Result<(Kept, Store), Error> {
    let _alone = place.exclusive().map_err(failed("held alone"))?;
    match place.swept(STAGING) {
        // On FAT a name is never taken away through the kernel's driver
        // (decision 0067); a person's data place is no FAT volume atomos
        // makes, and what is left there stays.
        Err(error) if error.kind() != std::io::ErrorKind::Unsupported => {
            return Err(failed("cleared of a stopped start's copy")(error));
        }
        _ => {}
    }
    // Opened as a key's file is, held to being a regular file: a named pipe
    // in its place is refused, never waited on by the session's start.
    match place.regular(OsStr::new(FILE)) {
        Ok(file) => {
            let opened = named_key(directory, file)?;
            first_taken_away(place)?;
            Ok(opened)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            unkeyed(place, directory, now)
        }
        Err(source) => Err(failed("read")(source)),
    }
}

/// No key in `place`, at `directory`: both made, where no store is there
/// either; else the store's key named from [`FIRST`], where a first start
/// laid it and was cut before it named it.
fn unkeyed(place: &Directory, directory: &Path, now: u64) -> Result<(Kept, Store), Error> {
    match std::fs::symlink_metadata(directory.join(store::FILE)) {
        Ok(_) => finished(place, directory),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => made(place, directory, now),
        Err(source) => Err(store::Error::File {
            doing: "read",
            source,
        }
        .into()),
    }
}

/// What `doing` to the key's file failed with, as an [`Error::File`].
fn failed(doing: &'static str) -> impl FnOnce(std::io::Error) -> Error {
    move |source| Error::File { doing, source }
}

/// What `doing` to [`FIRST`] failed with, as an [`Error::First`].
fn failed_first(doing: &'static str) -> impl FnOnce(std::io::Error) -> Error {
    move |source| Error::First { doing, source }
}

/// The key `file` read: a key's length, the person's alone.
fn read(mut file: Reader) -> Result<Key, Error> {
    // One byte more than a key, to see a longer file for what it is; read
    // into secret memory that wipes it.
    let mut read = SecretBox::<[u8; KEY + 1]>::default();
    let length = file
        .read(read.expose_secret_mut())
        .map_err(failed("read"))?;
    if length != KEY {
        return Err(Error::Length { length });
    }
    let mode = file
        .metadata()
        .map_err(failed("read"))?
        .permissions()
        .mode()
        & 0o777;
    if mode & 0o077 != 0 {
        return Err(Error::Exposed { mode });
    }
    let mut key = Key::default();
    key.expose_secret_mut()
        .copy_from_slice(read.expose_secret().get(..KEY).unwrap_or_default());
    Ok(key)
}

/// `key`, found as [`FILE`] in `place`, proven on the disk
/// ([`Kept::proven`]): its same bytes written over it whole by the one
/// replacement, synced with the directory.
fn proven(place: &Directory, key: &Key) -> Result<(), Error> {
    place
        .replace(
            OsStr::new(FILE),
            (Attributes::mode(0o600), Existing::Replaced),
            STAGING,
            |content| content.write_all(key.expose_secret()),
        )
        .map_err(failed("proven"))
}

/// The key named [`FILE`] at `directory`, opened as `file`: read and
/// checked, not yet proven ([`Kept::proven`]), and the store it opens --
/// nothing written.
fn named_key(directory: &Path, file: Reader) -> Result<(Kept, Store), Error> {
    let key = read(file)?;
    let store = Store::open(directory, &key)?;
    Ok((Kept { key, proven: false }, store))
}

/// [`FIRST`] taken away from `place` where it is there, the key named
/// having opened the store: what a first start a crash stopped after it
/// named its key left -- a copy of that key --, or a key of no store's.
/// Where it is not there, nothing is written.
fn first_taken_away(place: &Directory) -> Result<(), Error> {
    match place.removed(OsStr::new(FIRST)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(failed_first("taken away")(error))
        }
        _ => Ok(()),
    }
}

/// A key made in `place`, at `directory`, with the person's first store,
/// made `now`, and named [`FILE`] -- [`FIRST`]'s key, where a first start
/// cut short laid one --; or the key and the store another start made
/// meanwhile.
fn made(place: &Directory, directory: &Path, now: u64) -> Result<(Kept, Store), Error> {
    laid_first(place, directory, now, true)
}

/// [`made`], asked `again` once more where another start laid [`FIRST`]
/// between this one's look and its laying: that key is taken then.
fn laid_first(
    place: &Directory,
    directory: &Path,
    now: u64,
    again: bool,
) -> Result<(Kept, Store), Error> {
    let (key, laid) = match place.regular(OsStr::new(FIRST)) {
        Ok(file) => (read(file)?, false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let key = random::key(KeyKind::SecretService)?;
            match place.replace(
                OsStr::new(FIRST),
                (Attributes::mode(0o600), Existing::Refused),
                STAGING,
                |content| content.write_all(key.expose_secret()),
            ) {
                Ok(()) => (key, true),
                // Another start laid one meanwhile: its key is the one.
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && again => {
                    return laid_first(place, directory, now, false);
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    return finished(place, directory);
                }
                Err(source) => return Err(failed("made")(source)),
            }
        }
        Err(source) => return Err(failed_first("read")(source)),
    };
    let sealed = Store::first(now);
    let store = if store::keep_first(&sealed.bytes(), directory, &key)? {
        sealed
    } else {
        // A store another start wrote meanwhile: under this key, where that
        // start took it from [`FIRST`]; under its own named, where it
        // finished before this start laid one -- which goes again, a key of
        // no store's.
        match Store::open(directory, &key) {
            Ok(store) => store,
            // Sealed under another key alone -- never for a store that could
            // not be read, whose key this may be: a key laid after the store's
            // was named, this start's own -- taken away again -- or another
            // start's read here, which that start takes away.
            Err(store::Error::Shut) => {
                if laid {
                    place
                        .removed(OsStr::new(FIRST))
                        .map_err(failed_first("taken away"))?;
                }
                return finished(place, directory);
            }
            Err(error) => return Err(error.into()),
        }
    };
    named(place, directory, (key, store))
}

/// [`FIRST`]'s key, its store there, written whole as [`FILE`] in `place`,
/// at `directory`, and [`FIRST`] taken away -- the key proven by that
/// write; or, where another start named it meanwhile, that key and the
/// store it opens.
fn named(
    place: &Directory,
    directory: &Path,
    (key, store): (Key, Store),
) -> Result<(Kept, Store), Error> {
    match place.replace(
        OsStr::new(FILE),
        (Attributes::mode(0o600), Existing::Refused),
        STAGING,
        |content| content.write_all(key.expose_secret()),
    ) {
        Ok(()) => {
            first_taken_away(place)?;
            Ok((Kept { key, proven: true }, store))
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let file = place.regular(OsStr::new(FILE)).map_err(failed("read"))?;
            named_key(directory, file)
        }
        Err(source) => Err(failed("made")(source)),
    }
}

/// No key named in `place`, at `directory`, a store there or another
/// start's on its way: [`FIRST`]'s key -- laid by a first start cut, or
/// running, before it named it -- named now where the store opens under
/// it, and the store opened; else the key another start named meanwhile.
///
/// # Errors
///
/// [`Error::Unkeyed`] where no key opens it: its key is lost.
fn finished(place: &Directory, directory: &Path) -> Result<(Kept, Store), Error> {
    match place.regular(OsStr::new(FIRST)) {
        Ok(file) => {
            let key = read(file)?;
            match Store::open(directory, &key) {
                Ok(opened) => return named(place, directory, (key, opened)),
                // Sealed under another key: not this one's store.
                Err(store::Error::Shut) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => return Err(failed_first("read")(source)),
    }
    match place.regular(OsStr::new(FILE)) {
        Ok(file) => named_key(directory, file),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(Error::Unkeyed),
        Err(source) => Err(failed("read")(source)),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::path::Path;

    use atomos_secret::Key;
    use atomos_syscall_process::kept::Directory;
    use atomos_syscall_process::replacement::{STAGING_PREFIX, Step, injected};

    use super::{Error, FILE, FIRST, STAGING, finished, kept, made, unkeyed};
    use crate::store::{self, Store};

    /// The provider's kept place at `path`, as its program opens it.
    fn handed(path: &Path) -> Directory {
        Directory::handed(path).expect("handed")
    }

    /// The start of the provider whose place is `directory`, `now`: its key
    /// and its store, as [`kept`] has them.
    fn started(directory: &Path, now: u64) -> Result<(Key, Store), Error> {
        kept(&handed(directory), directory, now).map(|(kept, store)| (kept.key, store))
    }

    /// [`made`] in `directory`, `now`: the step after a start's look found
    /// no key and no store.
    fn making(directory: &Path, now: u64) -> Result<(Key, Store), Error> {
        made(&handed(directory), directory, now).map(|(kept, store)| (kept.key, store))
    }

    /// [`finished`] in `directory`, a store there or on its way.
    fn finishing(directory: &Path) -> Result<(Key, Store), Error> {
        finished(&handed(directory), directory).map(|(kept, store)| (kept.key, store))
    }

    /// A key of `byte`s.
    fn key(byte: u8) -> Key {
        let mut key = Key::default();
        key.expose_secret_mut().fill(byte);
        key
    }

    /// The names in `directory`.
    fn names(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(directory)
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    /// `key` laid in `directory` as [`FIRST`]: what a first start cut
    /// before it named its key leaves.
    fn laid(directory: &Path, key: &Key) {
        let path = directory.join(FIRST);
        std::fs::write(&path, key.expose_secret()).expect("written");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the key file this test wrote, the person's alone"
        )]
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("its own");
    }

    /// `key` named in `directory` as [`FILE`], the person's alone: what a
    /// start that finished leaves.
    fn named_key(directory: &Path, key: &Key) {
        let path = directory.join(FILE);
        std::fs::write(&path, key.expose_secret()).expect("written");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the key file this test wrote, the person's alone"
        )]
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("its own");
    }

    /// `name` in `directory` a link to itself: a name that is there and
    /// opens as nothing, its every open refused (ELOOP).
    fn looped(directory: &Path, name: &str) {
        std::os::unix::fs::symlink(name, directory.join(name)).expect("a link");
    }

    /// Verifies: D-20261225-0413-3. Technique: error guessing, a store's
    /// place that cannot be looked at -- below a file. Oracle: the brief of
    /// madeonce, item 5 -- a store not known to be absent is never taken
    /// for a first start's: the look's error, naming the store.
    #[test]
    fn a_store_that_cannot_be_looked_at_is_an_error_and_never_a_first_start() {
        let dir = tempfile::tempdir().expect("a directory");
        let file = dir.path().join("a-file");
        std::fs::write(&file, b"").expect("written");
        let refused = unkeyed(&handed(dir.path()), &file, 1).expect_err("no look");
        assert!(
            matches!(
                &refused,
                Error::Store(stored) if matches!(
                    stored.as_ref(),
                    store::Error::File { doing: "read", source }
                        if source.kind() == std::io::ErrorKind::NotADirectory
                )
            ),
            "{refused:?}"
        );
        assert_eq!(std::fs::read(&file).expect("read"), b"", "nothing made");
        assert_eq!(names(dir.path()), ["a-file".to_owned()], "nothing made");
    }

    /// Verifies: D-20261225-0413-3. Technique: error guessing, a link in
    /// the first key's place that opens as nothing. Oracle: the opener of a
    /// kept key's file (`atomos_syscall_process::kept::Directory::regular`):
    /// the link is never followed, the start refused naming the first key,
    /// and nothing replaced -- neither the link nor the named key.
    #[test]
    fn a_link_in_the_first_key_s_place_is_refused_by_name_and_nothing_replaced() {
        let dir = tempfile::tempdir().expect("a directory");
        store::keep(&Store::first(3).bytes(), dir.path(), &key(11)).expect("kept");
        named_key(dir.path(), &key(11));
        let first = dir.path().join(FIRST);
        std::os::unix::fs::symlink("nowhere", &first).expect("a link");
        let refused = making(dir.path(), 4).expect_err("refused");
        let link = handed(dir.path())
            .regular(std::ffi::OsStr::new(FIRST))
            .expect_err("the link")
            .to_string();
        assert!(
            matches!(
                &refused,
                Error::First { doing: "read", source } if source.to_string() == link
            ),
            "{refused:?}"
        );
        assert_eq!(
            std::fs::read_link(&first).expect("still the link"),
            Path::new("nowhere")
        );
        assert_eq!(
            std::fs::read(dir.path().join(FILE)).expect("read"),
            key(11).expose_secret()
        );
    }

    /// Verifies: D-20261225-0413-3, REQ-VAULT-249. Technique:
    /// fault-injection -- a named pipe nobody writes laid in the first
    /// key's place, as a person's first start reaches it. Oracle: the bound
    /// of an answer's time (`Timeout::Answer`), which a start waiting for a
    /// writer never meets: the start is refused at once, by the pipe's kind
    /// and naming the first key, and nothing is made beside the pipe.
    #[test]
    fn a_named_pipe_in_the_first_key_s_place_is_refused_without_a_wait() {
        let dir = tempfile::tempdir().expect("a directory");
        let first = dir.path().join(FIRST);
        atomos_testkit::faults::placed(atomos_testkit::faults::Placed::NamedPipe, &first);
        let directory = dir.path().to_owned();
        let (said, answer) = std::sync::mpsc::channel();
        let began = std::time::Instant::now();
        // In a thread of its own: a start that waited on the pipe would
        // never answer, and the bound below fails it instead of hanging.
        std::thread::spawn(move || {
            let refused = started(&directory, 1).map(|_| ());
            said.send(refused).expect("the test waits");
        });
        let bound = atomos_testkit::timeout::Timeout::Answer.duration();
        let refused = answer
            .recv_timeout(bound)
            .expect("the start answered within an answer's time")
            .expect_err("refused");
        assert!(began.elapsed() < bound);
        assert!(
            matches!(&refused, Error::First { doing: "read", .. }),
            "{refused:?}"
        );
        assert!(
            atomos_error::said(&refused).contains("it is a named pipe, not a regular file"),
            "{refused:?}"
        );
        assert_eq!(names(dir.path()), [FIRST.to_owned()]);
    }

    /// Verifies: D-20261225-0413-3. Technique: error guessing, each key's
    /// name there and opening as nothing (a link to itself): the first
    /// key's as a start lays its own and as it finishes another's, the
    /// named key's as it finishes. Oracle: the brief of madeonce, item 5 --
    /// a key not known to be absent is never replaced: the open's error,
    /// naming the file.
    #[test]
    fn a_key_whose_name_cannot_be_opened_is_an_error_naming_it_and_never_replaced() {
        // The error the opener of a kept key's file gives the link itself,
        // the oracle: refused by its kind, never followed.
        let refused_reading = |refused: &Error, directory: &Path, name: &str| {
            let looping = handed(directory)
                .regular(std::ffi::OsStr::new(name))
                .expect_err("a link");
            // Named by its role: the first key's or the named key's.
            let ((
                Error::First {
                    doing: "read",
                    source,
                },
                FIRST,
            )
            | (
                Error::File {
                    doing: "read",
                    source,
                },
                FILE,
            )) = (refused, name)
            else {
                panic!("{name}: {refused:?}");
            };
            assert!(
                source.kind() != std::io::ErrorKind::NotFound
                    && source.to_string() == looping.to_string(),
                "{refused:?}"
            );
        };
        // The first key's, as the start lays its own.
        let dir = tempfile::tempdir().expect("a directory");
        looped(dir.path(), FIRST);
        refused_reading(
            &making(dir.path(), 1).expect_err("unread"),
            dir.path(),
            FIRST,
        );
        // The first key's, as the start finishes another's.
        refused_reading(
            &finishing(dir.path()).expect_err("unread"),
            dir.path(),
            FIRST,
        );
        // The named key's, no first key there.
        let dir = tempfile::tempdir().expect("a directory");
        looped(dir.path(), FILE);
        refused_reading(
            &finishing(dir.path()).expect_err("unread"),
            dir.path(),
            FILE,
        );
        assert_eq!(names(dir.path()), [FILE.to_owned()], "nothing made");
    }

    /// Verifies: D-20261225-0413-3. Technique: decision table over the key a
    /// start holds as it finds a store sealed under another -- one it laid
    /// itself, or a first key laid before it. Oracle: the brief of
    /// madeonce, item 5 -- the store is never replaced; the key it is
    /// sealed under, named, is taken, and a first key the start laid is
    /// taken away again.
    #[test]
    fn a_store_sealed_under_another_key_is_taken_with_its_named_key() {
        // The start lays a key of its own: taken away again.
        let dir = tempfile::tempdir().expect("a directory");
        store::keep(&Store::first(5).bytes(), dir.path(), &key(12)).expect("kept");
        named_key(dir.path(), &key(12));
        let (taken, store) = making(dir.path(), 6).expect("the named key taken");
        assert_eq!(taken.expose_secret(), key(12).expose_secret());
        assert_eq!(store.bytes(), Store::first(5).bytes());
        assert_eq!(names(dir.path()), [FILE.to_owned(), store::FILE.to_owned()]);
        // A first key laid before, the store not under it: left, for the
        // start that laid it.
        let dir = tempfile::tempdir().expect("a directory");
        store::keep(&Store::first(5).bytes(), dir.path(), &key(12)).expect("kept");
        named_key(dir.path(), &key(12));
        laid(dir.path(), &key(13));
        let (taken, store) = making(dir.path(), 6).expect("the named key taken");
        assert_eq!(taken.expose_secret(), key(12).expose_secret());
        assert_eq!(store.bytes(), Store::first(5).bytes());
        assert_eq!(
            std::fs::read(dir.path().join(FIRST)).expect("left"),
            key(13).expose_secret()
        );
    }

    /// Verifies: D-20261225-0413-3. Technique: state transition of two
    /// starts, the interleaving the test's: a start that read a first key
    /// finds its store written under it by another -- which then named the
    /// key, or did not yet. Oracle: the brief of madeonce, item 5 -- the
    /// store written is opened, never replaced, and the key it opens under
    /// is the one named.
    #[test]
    fn a_first_key_s_store_written_by_another_start_is_opened_and_its_key_named() {
        for named_meanwhile in [false, true] {
            let dir = tempfile::tempdir().expect("a directory");
            store::keep(&Store::first(15).bytes(), dir.path(), &key(16)).expect("kept");
            laid(dir.path(), &key(16));
            if named_meanwhile {
                named_key(dir.path(), &key(16));
            }
            let (taken, store) = making(dir.path(), 17).expect("the first key's store");
            assert_eq!(taken.expose_secret(), key(16).expose_secret());
            assert_eq!(store.bytes(), Store::first(15).bytes(), "{named_meanwhile}");
            assert_eq!(
                std::fs::read(dir.path().join(FILE)).expect("named"),
                key(16).expose_secret()
            );
        }
    }

    /// Verifies: D-20261225-0413-3. Technique: error guessing, a store
    /// there that is no store's -- as a start lays its first key, and as it
    /// finishes another's. Oracle: the brief of madeonce, item 5 -- a store
    /// that cannot be read is never replaced nor taken for one sealed under
    /// another key: its error.
    #[test]
    fn a_store_that_is_no_store_s_is_an_error_and_never_replaced() {
        let foreign = |refused: &Error| {
            assert!(
                matches!(refused, Error::Store(stored) if matches!(stored.as_ref(), store::Error::Foreign)),
                "{refused:?}"
            );
        };
        let dir = tempfile::tempdir().expect("a directory");
        let store = dir.path().join(store::FILE);
        std::fs::write(&store, b"no store").expect("written");
        foreign(&making(dir.path(), 1).expect_err("unread"));
        laid(dir.path(), &key(14));
        foreign(&finishing(dir.path()).expect_err("unread"));
        assert_eq!(std::fs::read(&store).expect("read"), b"no store");
    }

    /// Verifies: D-20261225-0413-3. Technique: state transition, the
    /// person's first start and every start after. Oracle: the brief of
    /// madeonce, item 5 -- the first store written in the act that makes
    /// its key; key and store there: opened.
    #[test]
    fn the_key_and_the_first_store_are_made_once_the_person_s_alone_and_read_ever_after() {
        let dir = tempfile::tempdir().expect("a directory");
        let (made, begun) = started(dir.path(), 42).expect("made");
        assert_eq!(begun.bytes(), Store::first(42).bytes());
        let file = dir.path().join(FILE);
        for path in [&file, &dir.path().join(store::FILE)] {
            let bits = std::fs::metadata(path).expect("there").permissions().mode();
            assert_eq!(bits & 0o777, 0o600, "{}", path.display());
        }
        assert_eq!(std::fs::read(&file).expect("read"), made.expose_secret());
        assert_eq!(names(dir.path()), [FILE.to_owned(), store::FILE.to_owned()]);
        let (read, store) = started(dir.path(), 99).expect("read");
        assert_eq!(read.expose_secret(), made.expose_secret());
        assert_eq!(
            store.bytes(),
            Store::first(42).bytes(),
            "the store kept, not a new one"
        );
        assert_ne!(made.expose_secret(), &[0; 32]);
    }

    /// Verifies: D-20261225-0413-3. Technique: decision table over the
    /// key (there or not) and the store (there or not, opening under the
    /// key a first start laid or under none). Oracle: the brief of
    /// madeonce, item 5: both there, opened; both absent, the person's
    /// first; key absent and store there, shut -- but a first store whose
    /// start was cut before its key was named, finished; key there and
    /// store absent, a loss, never an empty store.
    #[test]
    fn each_state_of_key_and_store_is_told_apart_and_a_loss_is_never_made_again_empty() {
        // Key there, store not: lost.
        let dir = tempfile::tempdir().expect("a directory");
        let (_, _) = started(dir.path(), 1).expect("made");
        std::fs::remove_file(dir.path().join(store::FILE)).expect("the store lost");
        let refused = started(dir.path(), 2).expect_err("lost");
        assert!(
            matches!(&refused, Error::Store(stored) if matches!(stored.as_ref(), store::Error::Lost)),
            "{refused:?}"
        );
        assert!(
            atomos_error::said(&refused)
                .starts_with("the secrets' store is not there, and the key it was sealed under is")
        );
        assert_eq!(names(dir.path()), [FILE.to_owned()], "no store made again");
        // Store there, no key, a first start's key it does not open under:
        // shut, no key made.
        let dir = tempfile::tempdir().expect("a directory");
        store::keep(&Store::first(1).bytes(), dir.path(), &key(3)).expect("kept");
        laid(dir.path(), &key(4));
        let refused = started(dir.path(), 2).expect_err("shut");
        assert!(matches!(refused, Error::Unkeyed), "{refused:?}");
        assert_eq!(
            atomos_error::said(&refused),
            "the secrets' store is there, and the key it was sealed under is not: it stays shut, \
             and no key is made beside it"
        );
        assert!(!dir.path().join(FILE).exists());
        // The first start's key the store opens under, cut before it was
        // named -- named now, the store opened.
        laid(dir.path(), &key(3));
        let (linked, opened) = started(dir.path(), 2).expect("finished");
        assert_eq!(linked.expose_secret(), key(3).expose_secret());
        assert_eq!(opened.bytes(), Store::first(1).bytes());
        assert_eq!(
            std::fs::read(dir.path().join(FILE)).expect("named"),
            key(3).expose_secret()
        );
        assert_eq!(names(dir.path()), [FILE.to_owned(), store::FILE.to_owned()]);
    }

    /// Verifies: D-20261225-0413-3. Technique: state transition, the first
    /// start cut after each of its writes -- its key laid, the store, the
    /// key named before its first name was taken away -- and the next start.
    /// Oracle: the brief of madeonce, item 5: every cut point told apart
    /// from a loss; the person's first store made once, under the key that
    /// is named, and no copy of it left.
    #[test]
    fn a_first_start_cut_after_any_write_is_finished_by_the_next_never_taken_for_a_loss() {
        // Cut after its key was laid: no store yet -- made under that key.
        let dir = tempfile::tempdir().expect("a directory");
        laid(dir.path(), &key(5));
        let (made, first) = started(dir.path(), 7).expect("made");
        assert_eq!(made.expose_secret(), key(5).expose_secret());
        assert_eq!(first.bytes(), Store::first(7).bytes());
        assert_eq!(
            Store::open(dir.path(), &made).expect("opens").bytes(),
            first.bytes()
        );
        // Cut after the store: its key named by the next start.
        let dir = tempfile::tempdir().expect("a directory");
        laid(dir.path(), &key(6));
        assert!(store::keep_first(&Store::first(8).bytes(), dir.path(), &key(6)).expect("kept"));
        let (taken, store) = started(dir.path(), 9).expect("finished");
        assert_eq!(taken.expose_secret(), key(6).expose_secret());
        assert_eq!(store.bytes(), Store::first(8).bytes());
        // After the name: the key read, nothing of the first start's left.
        let (again, _) = started(dir.path(), 10).expect("read");
        assert_eq!(again.expose_secret(), key(6).expose_secret());
        assert_eq!(names(dir.path()), [FILE.to_owned(), store::FILE.to_owned()]);
        // Cut after the key was named, before its first name was taken
        // away: the next start reads the key named and takes that copy away.
        laid(dir.path(), &key(6));
        let (again, _) = started(dir.path(), 11).expect("read");
        assert_eq!(again.expose_secret(), key(6).expose_secret());
        assert_eq!(names(dir.path()), [FILE.to_owned(), store::FILE.to_owned()]);
        // Its first name holding what cannot be taken away -- a directory --:
        // said, naming it, and the start refused.
        std::fs::create_dir(dir.path().join(FIRST)).expect("made");
        let refused = started(dir.path(), 12).expect_err("refused");
        assert!(
            matches!(
                &refused,
                Error::First {
                    doing: "taken away",
                    ..
                }
            ),
            "{refused:?}"
        );
    }

    /// Verifies: D-20261225-0413-3, REQ-SECRETS-18, REQ-FILE-1. Technique:
    /// fault injection -- a crash before each step of the first start's
    /// commit of its key laid, of its store, then of its key named, both
    /// stagings, through the replacement's `fault-injection`. Oracle: the
    /// brief of madeonce, item 5 -- the next start finishes what the first
    /// began, never takes it for a loss: one key, the store opening under
    /// it, the key laid whole kept; a key's file left beside them is a whole
    /// key under the provider's own name, which the next start takes away,
    /// and a store's is of the replacement's own name.
    #[test]
    fn a_power_cut_at_any_step_of_the_first_start_is_finished_by_the_next() {
        for unnamed_refused in [false, true] {
            for step in Step::ALL {
                for cut in ["key", "store", "name"] {
                    let dir = tempfile::tempdir().expect("a directory");
                    // The commit cut is the next one: the key laid before
                    // the store's, and the store written before the name's.
                    if cut != "key" {
                        laid(dir.path(), &key(9));
                    }
                    if cut == "name" {
                        assert!(
                            store::keep_first(&Store::first(1).bytes(), dir.path(), &key(9))
                                .expect("kept")
                        );
                    }
                    let staging = unnamed_refused.then(injected::unnamed_files_refused);
                    let crash = injected::crash_before(step);
                    let first = started(dir.path(), 1);
                    drop((crash, staging));
                    let case = format!(
                        "a crash before {step:?} of the {cut}, unnamed files refused: \
                         {unnamed_refused}"
                    );
                    // What the stop left beside the key: a whole key under
                    // the provider's own name.
                    for name in names(dir.path()) {
                        if name.starts_with(STAGING) {
                            assert_eq!(
                                std::fs::read(dir.path().join(&name)).expect("read").len(),
                                32,
                                "{case}: a whole key"
                            );
                        }
                    }
                    let laid_key = std::fs::read(dir.path().join(FIRST))
                        .ok()
                        .or_else(|| std::fs::read(dir.path().join(FILE)).ok());
                    let (next, store) = started(dir.path(), 2)
                        .unwrap_or_else(|why| panic!("{case}: the next start refused: {why}"));
                    if let Some(laid_key) = laid_key {
                        assert_eq!(next.expose_secret(), &laid_key[..], "{case}");
                    }
                    if cut != "key" {
                        assert_eq!(next.expose_secret(), key(9).expose_secret(), "{case}");
                    }
                    if let Ok((made, _)) = &first {
                        assert_eq!(made.expose_secret(), next.expose_secret(), "{case}");
                    }
                    assert_eq!(
                        Store::open(dir.path(), &next).expect("opens").bytes(),
                        store.bytes(),
                        "{case}"
                    );
                    // The next start took the key's copies away.
                    for name in names(dir.path()) {
                        assert!(
                            name == FILE || name == store::FILE || name.starts_with(STAGING_PREFIX),
                            "{case}: {name}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn starts_at_once_make_one_key_and_one_store_whole_and_take_them_all() {
        let dir = tempfile::tempdir().expect("a directory");
        let keys: Vec<(Vec<u8>, Vec<u8>)> = std::thread::scope(|scope| {
            let starts: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| started(dir.path(), 1).expect("a key")))
                .collect();
            starts
                .into_iter()
                .map(|start| {
                    let (key, store) = start.join().expect("a start");
                    (key.expose_secret().to_vec(), store.bytes())
                })
                .collect()
        });
        // One key, whole, taken by every start, the one store opening
        // under it; nothing of theirs left.
        let file = std::fs::read(dir.path().join(FILE)).expect("the key");
        assert_eq!(file.len(), 32);
        assert!(
            keys.iter()
                .all(|(key, store)| *key == file && *store == Store::first(1).bytes()),
            "{keys:?}"
        );
        assert_eq!(names(dir.path()), [FILE.to_owned(), store::FILE.to_owned()]);
    }

    /// State transition of two starts racing, the interleaving the test's,
    /// not the scheduler's: the second start's open found no key -- [`made`]
    /// is the step that follows it, called here -- then the first start
    /// made its key and store and named the key, then the second start
    /// lays a key of its own, writes its store, which is refused, takes its
    /// key away again and takes the first's. Oracle: the replacement's
    /// refusal of a file there, the key file's bytes and the store's seal.
    /// One key and one store result, the first start's, never replaced --
    /// its file written again with its own bytes to prove it.
    #[test]
    fn a_start_that_comes_second_takes_the_first_start_s_key_and_store() {
        let dir = tempfile::tempdir().expect("a directory");
        let file = dir.path().join(FILE);
        let (first, store) = started(dir.path(), 1).expect("the first start's");
        let (second, taken) = making(dir.path(), 2).expect("the first start's taken");
        assert_eq!(second.expose_secret(), first.expose_secret());
        assert_eq!(taken.bytes(), store.bytes());
        assert_eq!(std::fs::read(&file).expect("read"), first.expose_secret());
        assert_eq!(names(dir.path()), [FILE.to_owned(), store::FILE.to_owned()]);
    }

    #[test]
    fn a_key_that_appeared_meanwhile_is_taken_and_never_replaced() {
        let dir = tempfile::tempdir().expect("a directory");
        // A name that links as one and opens as none: where another
        // start's key appeared, the link refuses, and that key is read. The
        // start's look found no key -- [`made`] is the step that follows it,
        // called here: `kept`'s own look refuses a link at once, by its kind.
        let file = dir.path().join(FILE);
        std::os::unix::fs::symlink("nowhere", &file).expect("a link");
        let said = making(dir.path(), 1).expect_err("unread").to_string();
        assert_eq!(said, "the store's key could not be read");
        assert_eq!(
            names(dir.path()),
            [FILE.to_owned(), FIRST.to_owned(), store::FILE.to_owned()]
        );
        assert_eq!(
            std::fs::read_link(&file).expect("still the link"),
            Path::new("nowhere")
        );
    }

    #[test]
    fn a_file_that_is_no_key_is_refused_and_never_replaced() {
        let dir = tempfile::tempdir().expect("a directory");
        let file = dir.path().join(FILE);
        for length in [0, 31, 33, 100] {
            std::fs::write(&file, vec![7; length]).expect("written");
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the key file this test wrote, the person's alone"
            )]
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))
                .expect("the person's alone");
            let said = started(dir.path(), 1).expect_err("refused").to_string();
            assert_eq!(
                said,
                format!(
                    "the store's key is {} bytes long, not a key's 32",
                    length.min(33)
                )
            );
            assert_eq!(std::fs::read(&file).expect("read").len(), length);
        }
    }

    #[test]
    fn a_key_others_may_reach_is_refused_and_never_replaced() {
        let dir = tempfile::tempdir().expect("a directory");
        let file = dir.path().join(FILE);
        store::keep(&Store::first(1).bytes(), dir.path(), &key(7)).expect("kept");
        for mode in [0o640, 0o604, 0o620] {
            std::fs::write(&file, [7; 32]).expect("written");
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the key file this test wrote, exposed to provoke"
            )]
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode))
                .expect("exposed");
            let said = started(dir.path(), 1).expect_err("refused").to_string();
            assert_eq!(
                said,
                format!(
                    "the store's key has the mode {mode:o}: others than the person may reach it"
                )
            );
            assert_eq!(std::fs::read(&file).expect("read"), [7; 32]);
        }
        // The person's alone, the same key is taken (the control).
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the key file this test wrote, the person's alone again"
        )]
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o400)).expect("kept");
        assert_eq!(
            started(dir.path(), 1).expect("taken").0.expose_secret(),
            &[7; 32]
        );
    }

    /// Verifies: REQ-SEC-250. Technique: partition -- a key's file that is
    /// a directory, one in a directory gone under the provider, one that is
    /// a named pipe. Oracle: the journal's content rule (CONTRIBUTING §12d): each
    /// is said of "the store's key" and the step that failed, never by the
    /// file's path below the person's home (the lengths and modes refused
    /// are said so in the tests above).
    #[test]
    fn a_key_that_cannot_be_had_is_said_by_its_role_and_the_step() {
        let dir = tempfile::tempdir().expect("a directory");
        std::fs::create_dir(dir.path().join(FILE)).expect("made");
        let said = started(dir.path(), 1).expect_err("unread").to_string();
        assert_eq!(said, "the store's key could not be read");
        // The place gone under the provider: no key there, and none made.
        let gone = dir.path().join("gone");
        std::fs::create_dir(&gone).expect("made");
        let held = handed(&gone);
        std::fs::remove_dir(&gone).expect("removed");
        let said = kept(&held, &gone, 1).expect_err("unmade").to_string();
        assert_eq!(said, "the store's key could not be made");
        // A named pipe nobody writes in its place: refused at once, by its
        // kind, never waited on (REQ-VAULT-249, fault-injection).
        let piped = tempfile::tempdir().expect("a directory");
        atomos_testkit::faults::placed(
            atomos_testkit::faults::Placed::NamedPipe,
            &piped.path().join(FILE),
        );
        let refused = atomos_error::said(&started(piped.path(), 1).expect_err("refused"));
        assert!(
            refused.contains("it is a named pipe, not a regular file"),
            "{refused}"
        );
    }

    /// Verifies: REQ-FILE-2. Technique: fault injection and counting -- a
    /// key found at its name, the syncs of its start and of its proofs
    /// counted, then failed, through the replacement's seam. Oracle:
    /// specification (assurance-r6-1, secretsroom) -- a start that finds the
    /// key and its store and no stopped start's staged copy writes nothing,
    /// so that it starts on a full home; the key is written again with its
    /// own bytes and synced with its directory before the first change is
    /// sealed under it, once per process; where that proof fails, it is not
    /// proven, the file still holds it, and the next change proves it again.
    #[test]
    fn a_key_found_is_read_without_a_write_and_proven_once_before_it_seals() {
        let dir = tempfile::tempdir().expect("a directory");
        let (made, _) = started(dir.path(), 1).expect("made");
        let file = dir.path().join(FILE);
        let before = std::fs::metadata(&file).expect("there");
        let counted = injected::syncs_counted();
        let directory = handed(dir.path());
        let (mut found, _) = kept(&directory, dir.path(), 2).expect("found");
        assert_eq!(counted.taken(), 0, "a key found is read, nothing written");
        let after = std::fs::metadata(&file).expect("there");
        assert_eq!(
            (after.ino(), after.ctime(), after.ctime_nsec()),
            (before.ino(), before.ctime(), before.ctime_nsec()),
            "the key's file untouched by a start that found it"
        );
        assert_eq!(names(dir.path()), [FILE, store::FILE]);
        assert_eq!(found.key().expose_secret(), made.expose_secret());
        let proven = found
            .proven(&directory)
            .expect("proven")
            .expose_secret()
            .to_vec();
        assert_eq!(counted.taken(), 2, "the file's sync and its directory's");
        assert_eq!(proven, made.expose_secret());
        found.proven(&directory).expect("proven already");
        assert_eq!(counted.taken(), 0, "once per process");
        drop(counted);
        // Its proof failing, as on a full home: the start takes it all the
        // same, and no change is sealed under it until a proof holds.
        let failing = injected::syncs_failing(0, 1);
        let (mut unproven, _) =
            kept(&directory, dir.path(), 3).expect("found on a home that takes no write");
        let said = unproven
            .proven(&directory)
            .expect_err("unproven")
            .to_string();
        drop(failing);
        assert_eq!(said, "the store's key could not be proven");
        assert_eq!(
            std::fs::read(dir.path().join(FILE)).expect("read"),
            made.expose_secret()
        );
        assert_eq!(names(dir.path()), [FILE, store::FILE]);
        let counted = injected::syncs_counted();
        unproven
            .proven(&directory)
            .expect("proven at the next change");
        assert_eq!(counted.taken(), 2, "proven again, the first proof failed");
    }
}
