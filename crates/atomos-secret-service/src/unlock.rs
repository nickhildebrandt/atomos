// SPDX-License-Identifier: Apache-2.0

//! The key the person's store is sealed under: what unlocks it with the
//! session (decision 0242).
//!
//! **What is decided**: the login daemon hands it over once the person
//! logged in -- derived from the person's key of roadmap M6.27, which the
//! person's password opens at login, under a label of its own -- so that
//! the store opens with the session and with nothing else, and the key is
//! escrowed with the person's key. The provider asks for nothing itself:
//! no password prompt, which could not work with an automatic login or a
//! passkey, the reason the research gave against gnome-keyring's.
//!
//! **What stands in until then** -- the login daemon (roadmap M22.16) runs,
//! but hands over no key yet -- ([`kept`]), behind the same one function
//! the provider takes its key from: a random key made at the person's
//! first start, in a file of the person's own beside the store, read on
//! every later start. It protects the store as much as the person's home
//! is protected at rest -- the encrypted home dataset where the machine
//! has one -- and no more: the seal then keeps a copied store from being
//! read without the key file, and a store changed outside the provider
//! from being taken for its own. When the login daemon hands the key
//! over, this file and the function go.

use std::io::{Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use atomos_cryptography::random;
use atomos_secret::{KEY, Key, SecretBox};

/// The file the stand-in's key is kept in, in the provider's directory.
pub const FILE: &str = "key";

/// What the file a key is written to before it is linked as [`FILE`] is
/// named, a start's own random suffix after it: a key appears whole or not
/// at all, and two starts at once never write one file.
pub const WRITING: &str = "key.new";

/// Why no key was had.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The key's file could not be read or made.
    #[error("the store's key {} could not be {doing}", path.display())]
    File {
        /// `read` or `made`.
        doing: &'static str,
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The file is not a key: another length than a key's.
    #[error("the store's key {} is {length} bytes long, not a key's {KEY}", path.display())]
    Length {
        /// The file.
        path: PathBuf,
        /// Its length.
        length: usize,
    },
    /// The file is readable or writable by others than the person: the
    /// key is no longer theirs alone, and is not used.
    #[error(
        "the store's key {} has the mode {mode:o}: others than the person may reach it",
        path.display()
    )]
    Exposed {
        /// The file.
        path: PathBuf,
        /// Its permissions.
        mode: u32,
    },
    /// No key could be made.
    #[error(transparent)]
    Unrandom(#[from] random::Unavailable),
}

/// The key kept in `directory`, made there at the first start: the
/// stand-in for the login daemon's hand-over.
///
/// A key made is written whole to a file of this start's own
/// ([`WRITING`]), synced, and only then linked as [`FILE`] and the
/// directory synced: a start that ends between -- a crash, a full disk --
/// leaves no key file short of a key, which no later start could open the
/// store with. A link never replaces a key that appeared meanwhile -- by
/// another start at once -- and that key is read instead.
///
/// # Errors
///
/// [`Error`]: a file that cannot be read or made, or that is not a key.
/// A file that is there is never replaced: a store sealed under it would
/// be lost.
pub fn kept(directory: &Path) -> Result<Key, Error> {
    let path = directory.join(FILE);
    match std::fs::File::open(&path) {
        Ok(file) => read(file, path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => made(directory, path),
        Err(source) => Err(Error::File {
            doing: "read",
            path,
            source,
        }),
    }
}

/// What `doing` to `path` failed with, as an [`Error::File`].
fn failed(doing: &'static str, path: &Path) -> impl FnOnce(std::io::Error) -> Error {
    let path = path.to_owned();
    move |source| Error::File {
        doing,
        path,
        source,
    }
}

/// The key `file`, at `path`, read: a key's length, the person's alone.
fn read(mut file: std::fs::File, path: PathBuf) -> Result<Key, Error> {
    // One byte more than a key, to see a longer file for what it is; read
    // into a box that wipes it.
    let mut read = SecretBox::new(Box::new(vec![0_u8; KEY + 1]));
    let length = file
        .read(read.expose_secret_mut())
        .map_err(failed("read", &path))?;
    if length != KEY {
        return Err(Error::Length { path, length });
    }
    let mode = file
        .metadata()
        .map_err(failed("read", &path))?
        .permissions()
        .mode()
        & 0o777;
    if mode & 0o077 != 0 {
        return Err(Error::Exposed { path, mode });
    }
    let mut key = Key::default();
    key.expose_secret_mut()
        .copy_from_slice(read.expose_secret().get(..KEY).unwrap_or_default());
    Ok(key)
}

/// A key made in `directory` and linked as `path`, or the key another
/// start linked there meanwhile.
fn made(directory: &Path, path: PathBuf) -> Result<Key, Error> {
    let mut key = Key::default();
    random::private(key.expose_secret_mut())?;
    let own = hex::encode(random::public_array::<8>()?);
    let writing = directory.join(format!("{WRITING}-{own}"));
    // A file of this start's own, made new: never one an earlier start, or
    // anyone, left there.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&writing)
        .map_err(failed("made", &path))?;
    // A link, not a rename: a key that appeared meanwhile is never
    // replaced.
    let linked = file
        .write_all(key.expose_secret())
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::hard_link(&writing, &path));
    // This start's own file goes, whatever came of it.
    let removed = std::fs::remove_file(&writing);
    match linked {
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let file = std::fs::File::open(&path).map_err(failed("read", &path))?;
            read(file, path)
        }
        linked => {
            linked
                .and(removed)
                .and_then(|()| std::fs::File::open(directory))
                .and_then(|kept| kept.sync_all())
                .map_err(failed("made", &path))?;
            Ok(key)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::{FILE, WRITING, kept, made};
    use crate::store::{self, Store};

    #[test]
    fn the_key_is_made_once_the_person_s_alone_and_read_ever_after() {
        let dir = tempfile::tempdir().expect("a directory");
        let made = kept(dir.path()).expect("made");
        let file = dir.path().join(FILE);
        let permissions = std::fs::metadata(&file)
            .expect("there")
            .permissions()
            .mode();
        assert_eq!(permissions & 0o777, 0o600);
        assert_eq!(std::fs::read(&file).expect("read"), made.expose_secret());
        let read = kept(dir.path()).expect("read");
        assert_eq!(read.expose_secret(), made.expose_secret());
        assert_ne!(made.expose_secret(), &[0; 32]);
    }

    /// The names in `directory`.
    fn names(directory: &std::path::Path) -> Vec<String> {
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

    #[test]
    fn starts_at_once_make_one_key_whole_and_take_it_all() {
        let dir = tempfile::tempdir().expect("a directory");
        // What an earlier start left half written is no start's now.
        let left = format!("{WRITING}-0000000000000000");
        std::fs::write(dir.path().join(&left), [1; 5]).expect("half written");
        let keys: Vec<Vec<u8>> = std::thread::scope(|scope| {
            let starts: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| kept(dir.path()).expect("a key")))
                .collect();
            starts
                .into_iter()
                .map(|start| start.join().expect("a start").expose_secret().to_vec())
                .collect()
        });
        // One key, whole, taken by every start; nothing of theirs left.
        let file = std::fs::read(dir.path().join(FILE)).expect("the key");
        assert_eq!(file.len(), 32);
        assert!(keys.iter().all(|key| *key == file), "{keys:?}");
        assert_eq!(names(dir.path()), [FILE.to_owned(), left]);
    }

    /// State transition of two starts racing for the key, the interleaving
    /// the test's, not the scheduler's: the second start's open found no
    /// key -- [`made`] is the step that follows it, called here -- then the
    /// first start made and linked its key and the store was sealed under
    /// it, then the second start links. Oracle: `link(2)`'s EEXIST, the key
    /// file's bytes and inode, the directory's names and the store's seal.
    /// One key file results, the first start's, never replaced; no writing
    /// file is left; both starts hold the one key the store opens under.
    #[test]
    fn a_start_that_links_second_takes_the_first_start_s_key() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = tempfile::tempdir().expect("a directory");
        let file = dir.path().join(FILE);
        // The first start: no key there, so it makes and links its own,
        // and the person's store is sealed under it.
        let first = kept(dir.path()).expect("the first start's key");
        let linked = std::fs::metadata(&file).expect("the first start's key file");
        let sealed = Store::first(1).bytes();
        store::keep(sealed.expose_secret(), dir.path(), &first).expect("the store sealed");
        // The second start, its open behind it: its own key, linked second.
        let second = made(dir.path(), file.clone()).expect("the first start's key taken");
        assert_eq!(second.expose_secret(), first.expose_secret());
        let after = std::fs::metadata(&file).expect("the key file");
        assert_eq!((after.dev(), after.ino()), (linked.dev(), linked.ino()));
        assert_eq!(std::fs::read(&file).expect("read"), first.expose_secret());
        assert_eq!(names(dir.path()), [FILE.to_owned(), store::FILE.to_owned()]);
        let opened = Store::open(dir.path(), &second, 2).expect("opened under the key taken");
        assert_eq!(opened.bytes().expose_secret(), sealed.expose_secret());
    }

    #[test]
    fn a_key_that_appeared_meanwhile_is_taken_and_never_replaced() {
        let dir = tempfile::tempdir().expect("a directory");
        // A name that opens as no file and links as one: where another
        // start's key appeared, the link refuses, and that key is read.
        let file = dir.path().join(FILE);
        std::os::unix::fs::symlink("nowhere", &file).expect("a link");
        let said = kept(dir.path()).expect_err("unread").to_string();
        assert!(said.ends_with("/key could not be read"), "{said}");
        assert_eq!(names(dir.path()), [FILE.to_owned()]);
        assert_eq!(
            std::fs::read_link(&file).expect("still the link"),
            std::path::Path::new("nowhere")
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
            let said = kept(dir.path()).expect_err("refused").to_string();
            assert!(
                said.ends_with(&format!("is {} bytes long, not a key's 32", length.min(33))),
                "{said}"
            );
            assert_eq!(std::fs::read(&file).expect("read").len(), length);
        }
    }

    #[test]
    fn a_key_others_may_reach_is_refused_and_never_replaced() {
        let dir = tempfile::tempdir().expect("a directory");
        let file = dir.path().join(FILE);
        for mode in [0o640, 0o604, 0o620] {
            std::fs::write(&file, [7; 32]).expect("written");
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the key file this test wrote, exposed to provoke"
            )]
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode))
                .expect("exposed");
            let said = kept(dir.path()).expect_err("refused").to_string();
            assert!(
                said.ends_with(&format!(
                    "has the mode {mode:o}: others than the person may reach it"
                )),
                "{said}"
            );
            assert_eq!(std::fs::read(&file).expect("read"), [7; 32]);
        }
        // The person's alone, the same key is taken (the control).
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the key file this test wrote, the person's alone again"
        )]
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o400)).expect("kept");
        assert_eq!(kept(dir.path()).expect("taken").expose_secret(), &[7; 32]);
    }

    #[test]
    fn a_key_that_cannot_be_read_or_made_says_where() {
        let dir = tempfile::tempdir().expect("a directory");
        std::fs::create_dir(dir.path().join(FILE)).expect("made");
        let said = kept(dir.path()).expect_err("unread").to_string();
        assert!(said.ends_with("/key could not be read"), "{said}");
        let said = kept(&dir.path().join("missing"))
            .expect_err("unmade")
            .to_string();
        assert!(said.ends_with("missing/key could not be made"), "{said}");
        // A file where the directory would be: no directory to open in.
        std::fs::write(dir.path().join("a-file"), b"").expect("written");
        let said = kept(&dir.path().join("a-file"))
            .expect_err("unread")
            .to_string();
        assert!(said.ends_with("a-file/key could not be read"), "{said}");
    }
}
