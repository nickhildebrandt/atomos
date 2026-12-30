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
//! every later start. It protects the store as much as the person's home
//! is protected at rest -- the encrypted home dataset where the machine
//! has one -- and no more: the seal then keeps a copied store from being
//! read without the key file, and a store changed outside the provider
//! from being taken for its own. When the login daemon hands the key
//! over, this file and the function go.

use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use atomos_cryptography::policy::keys::KeyKind;
use atomos_cryptography::random;
use atomos_secret::{KEY, Key, SecretBox};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

/// The file the stand-in's key is kept in, in the provider's directory.
pub const FILE: &str = "key";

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
    /// No randomness for the key's file's name.
    #[error(transparent)]
    Unrandom(#[from] random::Unavailable),
    /// No key could be made.
    #[error(transparent)]
    Unmade(#[from] random::Unmade),
}

/// The key kept in `directory`, made there at the first start: the
/// stand-in for the login daemon's hand-over.
///
/// A key made is written by the one replacement (CONTRIBUTING.md §5d rule
/// 52), refusing a file there: a start that ends at any point -- a crash, a
/// full disk -- leaves no key file short of a key, which no later start
/// could open the store with, and a key that appeared meanwhile -- by
/// another start at once -- is never replaced, but read instead.
///
/// # Errors
///
/// [`Error`]: a file that cannot be read or made, or that is not a key.
/// A file that is there is never replaced: a store sealed under it would
/// be lost.
pub fn kept(directory: &Path) -> Result<Key, Error> {
    let path = directory.join(FILE);
    // Opened as a key's file is, held to being a regular file: a named pipe
    // in its place is refused, never waited on by the session's start.
    match atomos_syscall_process::file::regular(&path) {
        Ok(file) => read(file, path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => made(path),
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
    // into secret memory that wipes it.
    let mut read = SecretBox::<[u8; KEY + 1]>::default();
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

/// A key made and laid at `path`, or the key another start laid there
/// meanwhile.
fn made(path: PathBuf) -> Result<Key, Error> {
    let key = random::key(KeyKind::SecretService)?;
    match replace(
        &path,
        Attributes::mode(0o600),
        Existing::Refused,
        |mut file| file.write_all(key.expose_secret()),
    ) {
        Ok(()) => Ok(key),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let file = std::fs::File::open(&path).map_err(failed("read", &path))?;
            read(file, path)
        }
        Err(source) => Err(failed("made", &path)(source)),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use atomos_syscall_process::replacement::{STAGING_PREFIX, Step, injected};

    use super::{FILE, kept, made};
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
        assert_eq!(names(dir.path()), [FILE.to_owned()]);
    }

    /// Verifies: REQ-FILE-1, REQ-FILE-4. Technique: fault-injection -- a
    /// crash before each step of the key's write, both stagings, through
    /// the replacement's `fault-injection`. Oracle: the invariant -- the
    /// start ends at its error; the next start reads the key the first laid
    /// where it was laid whole, or makes one where none was, and a file
    /// left beside it is a whole key under a name of the replacement's own.
    #[test]
    fn a_power_cut_at_any_step_leaves_no_key_or_a_whole_one() {
        for unnamed_refused in [false, true] {
            for step in Step::ALL {
                let dir = tempfile::tempdir().expect("a directory");
                let staging = unnamed_refused.then(injected::unnamed_files_refused);
                let crash = injected::crash_before(step);
                let first = kept(dir.path());
                drop((crash, staging));
                let case =
                    format!("a crash before {step:?}, unnamed files refused: {unnamed_refused}");
                let laid = std::fs::read(dir.path().join(FILE)).ok();
                let next = kept(dir.path()).expect("the next start's key");
                match (&first, &laid) {
                    // Stopped before the name was given: no key yet, and
                    // the next start made one.
                    (Err(_), None) => assert_eq!(next.expose_secret().len(), 32, "{case}"),
                    // The name was given before the stop, or the step is
                    // none the commit makes: that key is read.
                    (_, Some(laid)) => assert_eq!(next.expose_secret(), &laid[..], "{case}"),
                    (Ok(_), None) => panic!("{case}: a key made and not laid"),
                }
                if let Ok(made) = &first {
                    assert_eq!(made.expose_secret(), next.expose_secret(), "{case}");
                }
                for name in names(dir.path()) {
                    if name != FILE {
                        assert!(name.starts_with(STAGING_PREFIX), "{case}: {name}");
                        assert_eq!(
                            std::fs::read(dir.path().join(&name)).expect("read").len(),
                            32,
                            "{case}: a whole key"
                        );
                    }
                }
            }
        }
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
        store::keep(&sealed, dir.path(), &first).expect("the store sealed");
        // The second start, its open behind it: its own key, linked second.
        let second = made(file.clone()).expect("the first start's key taken");
        assert_eq!(second.expose_secret(), first.expose_secret());
        let after = std::fs::metadata(&file).expect("the key file");
        assert_eq!((after.dev(), after.ino()), (linked.dev(), linked.ino()));
        assert_eq!(std::fs::read(&file).expect("read"), first.expose_secret());
        assert_eq!(names(dir.path()), [FILE.to_owned(), store::FILE.to_owned()]);
        let opened = Store::open(dir.path(), &second, 2).expect("opened under the key taken");
        assert_eq!(opened.bytes(), sealed);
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
        // A named pipe nobody writes in its place: refused at once, by its
        // kind, never waited on (REQ-VAULT-249, fault-injection).
        let piped = tempfile::tempdir().expect("a directory");
        atomos_testkit::faults::placed(
            atomos_testkit::faults::Placed::NamedPipe,
            &piped.path().join(FILE),
        );
        let refused = atomos_error::said(&kept(piped.path()).expect_err("refused"));
        assert!(
            refused.contains("it is a named pipe, not a regular file"),
            "{refused}"
        );
    }
}
