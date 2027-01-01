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

use std::ffi::OsStr;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;

use atomos_cryptography::policy::keys::KeyKind;
use atomos_cryptography::random;
use atomos_secret::{KEY, Key, SecretBox};
use atomos_syscall_process::kept::{Directory, Reader};
use atomos_syscall_process::replacement::{Attributes, Existing};

/// What the name of a key a start is writing begins with until it takes
/// [`FILE`]: the provider's own, so that the next start takes away what a
/// start a crash stopped left -- a whole copy of the person's key, on a file
/// system without unnamed files (a home on FUSE) -- and nothing of others'.
pub const STAGING: &str = ".key-";

/// The file the stand-in's key is kept in, in the provider's directory.
pub const FILE: &str = "key";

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

/// The key kept in `directory`, the provider's kept place, made there at
/// the first start: the stand-in for the login daemon's hand-over.
///
/// A key made is written by the place's one write, the one replacement
/// (CONTRIBUTING.md §5d rule 52), refusing a file there: a start that ends
/// at any point -- a crash, a full disk -- leaves no key file short of a
/// key, which no later start could open the store with, and a key that
/// appeared meanwhile -- by another start at once -- is never replaced, but
/// read instead.
///
/// # Errors
///
/// [`Error`]: a file that cannot be read or made, or that is not a key.
/// A file that is there is never replaced by another key: a store sealed
/// under it would be lost. Found, it is read, nothing is written, and it
/// is proven before the first change is kept ([`Kept::proven`]).
///
/// Each start holds the place alone while it reads or makes the key, and
/// first takes away what a start a crash stopped left under [`STAGING`]:
/// a copy of the person's key, which no later write would otherwise ever
/// take away.
pub fn kept(directory: &Directory) -> Result<Kept, Error> {
    let _alone = directory.exclusive().map_err(failed("held alone"))?;
    match directory.swept(STAGING) {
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
    match directory.regular(OsStr::new(FILE)) {
        Ok(file) => read(file).map(|key| Kept { key, proven: false }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => made(directory),
        Err(source) => Err(failed("read")(source)),
    }
}

/// What `doing` to the key's file failed with, as an [`Error::File`].
fn failed(doing: &'static str) -> impl FnOnce(std::io::Error) -> Error {
    move |source| Error::File { doing, source }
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

/// `key`, found as [`FILE`] in `directory`, proven on the disk
/// ([`Kept::proven`]): its same bytes written over it whole by the one
/// replacement, synced with the directory.
fn proven(directory: &Directory, key: &Key) -> Result<(), Error> {
    directory
        .replace(
            OsStr::new(FILE),
            (Attributes::mode(0o600), Existing::Replaced),
            STAGING,
            |content| content.write_all(key.expose_secret()),
        )
        .map_err(failed("proven"))
}

/// A key made and laid as [`FILE`] in `directory`, or the key another
/// start laid there meanwhile, read as any key found.
fn made(directory: &Directory) -> Result<Kept, Error> {
    let key = random::key(KeyKind::SecretService)?;
    match directory.replace(
        OsStr::new(FILE),
        (Attributes::mode(0o600), Existing::Refused),
        STAGING,
        |content| content.write_all(key.expose_secret()),
    ) {
        Ok(()) => Ok(Kept { key, proven: true }),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let file = directory.open(OsStr::new(FILE)).map_err(failed("read"))?;
            read(file).map(|key| Kept { key, proven: false })
        }
        Err(source) => Err(failed("made")(source)),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    use atomos_syscall_process::kept::Directory;
    use atomos_syscall_process::replacement::{Step, injected};

    use super::{FILE, STAGING, kept, made};
    use crate::store::{self, Store};

    /// The provider's kept place at `path`, as its program opens it.
    fn handed(path: &std::path::Path) -> Directory {
        Directory::handed(path).expect("handed")
    }

    #[test]
    fn the_key_is_made_once_the_person_s_alone_and_read_ever_after() {
        let dir = tempfile::tempdir().expect("a directory");
        let made = kept(&handed(dir.path())).expect("made").key;
        let file = dir.path().join(FILE);
        let permissions = std::fs::metadata(&file)
            .expect("there")
            .permissions()
            .mode();
        assert_eq!(permissions & 0o777, 0o600);
        assert_eq!(std::fs::read(&file).expect("read"), made.expose_secret());
        let read = kept(&handed(dir.path())).expect("read").key;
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
                .map(|_| scope.spawn(|| kept(&handed(dir.path())).expect("a key").key))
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
    /// left beside it is a whole key under the provider's own name, which the
    /// next start takes away.
    #[test]
    fn a_power_cut_at_any_step_leaves_no_key_or_a_whole_one() {
        for unnamed_refused in [false, true] {
            for step in Step::ALL {
                let dir = tempfile::tempdir().expect("a directory");
                let staging = unnamed_refused.then(injected::unnamed_files_refused);
                let crash = injected::crash_before(step);
                let first = kept(&handed(dir.path()));
                drop((crash, staging));
                let case =
                    format!("a crash before {step:?}, unnamed files refused: {unnamed_refused}");
                let laid = std::fs::read(dir.path().join(FILE)).ok();
                // What the stop left beside the key: a whole key under the
                // provider's own name.
                for name in names(dir.path()) {
                    if name != FILE {
                        assert!(name.starts_with(STAGING), "{case}: {name}");
                        assert_eq!(
                            std::fs::read(dir.path().join(&name)).expect("read").len(),
                            32,
                            "{case}: a whole key"
                        );
                    }
                }
                let next = kept(&handed(dir.path())).expect("the next start's key").key;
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
                    assert_eq!(made.key.expose_secret(), next.expose_secret(), "{case}");
                }
                // The next start took it away: no copy of the key is left.
                assert_eq!(names(dir.path()), [FILE.to_owned()], "{case}");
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
        let dir = tempfile::tempdir().expect("a directory");
        let file = dir.path().join(FILE);
        // The first start: no key there, so it makes and links its own,
        // and the person's store is sealed under it.
        let first = kept(&handed(dir.path()))
            .expect("the first start's key")
            .key;
        let sealed = Store::first(1).bytes();
        store::keep(&sealed, dir.path(), &first).expect("the store sealed");
        // The second start, its open behind it: its own key, linked second.
        let second = made(&handed(dir.path()))
            .expect("the first start's key taken")
            .key;
        assert_eq!(second.expose_secret(), first.expose_secret());
        // The file holds the first start's key, read and never written
        // again, never the second's.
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
        let said = kept(&handed(dir.path())).expect_err("unread").to_string();
        assert_eq!(said, "the store's key could not be read");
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
            let said = kept(&handed(dir.path())).expect_err("refused").to_string();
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
        for mode in [0o640, 0o604, 0o620] {
            std::fs::write(&file, [7; 32]).expect("written");
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode))
                .expect("exposed");
            let said = kept(&handed(dir.path())).expect_err("refused").to_string();
            assert_eq!(
                said,
                format!(
                    "the store's key has the mode {mode:o}: others than the person may reach it"
                )
            );
            assert_eq!(std::fs::read(&file).expect("read"), [7; 32]);
        }
        // The person's alone, the same key is taken (the control).
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o400)).expect("kept");
        assert_eq!(
            kept(&handed(dir.path()))
                .expect("taken")
                .key
                .expose_secret(),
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
        let said = kept(&handed(dir.path())).expect_err("unread").to_string();
        assert_eq!(said, "the store's key could not be read");
        // The place gone under the provider: no key there, and none made.
        let gone = dir.path().join("gone");
        std::fs::create_dir(&gone).expect("made");
        let held = handed(&gone);
        std::fs::remove_dir(&gone).expect("removed");
        let said = kept(&held).expect_err("unmade").to_string();
        assert_eq!(said, "the store's key could not be made");
        // A named pipe nobody writes in its place: refused at once, by its
        // kind, never waited on (REQ-VAULT-249, fault-injection).
        let piped = tempfile::tempdir().expect("a directory");
        atomos_testkit::faults::placed(
            atomos_testkit::faults::Placed::NamedPipe,
            &piped.path().join(FILE),
        );
        let refused = atomos_error::said(&kept(&handed(piped.path())).expect_err("refused"));
        assert!(
            refused.contains("it is a named pipe, not a regular file"),
            "{refused}"
        );
    }

    /// Verifies: REQ-FILE-2. Technique: fault injection and counting -- a
    /// key found at its name, the syncs of its start and of its proofs
    /// counted, then failed, through the replacement's seam. Oracle:
    /// specification (assurance-r6-1, secretsroom) -- a start that finds the
    /// key and no stopped start's staged copy writes nothing, so that it
    /// starts on a full home; the key is written again with its own bytes
    /// and synced with its directory before the first change is sealed under
    /// it, once per process; where that proof fails, it is not proven, the
    /// file still holds it, and the next change proves it again.
    #[test]
    fn a_key_found_is_read_without_a_write_and_proven_once_before_it_seals() {
        let dir = tempfile::tempdir().expect("a directory");
        let made = kept(&handed(dir.path())).expect("made").key;
        let file = dir.path().join(FILE);
        let before = std::fs::metadata(&file).expect("there");
        let counted = injected::syncs_counted();
        let directory = handed(dir.path());
        let mut found = kept(&directory).expect("found");
        assert_eq!(counted.taken(), 0, "a key found is read, nothing written");
        let after = std::fs::metadata(&file).expect("there");
        assert_eq!(
            (after.ino(), after.ctime(), after.ctime_nsec()),
            (before.ino(), before.ctime(), before.ctime_nsec()),
            "the key's file untouched by a start that found it"
        );
        assert_eq!(names(dir.path()), [FILE]);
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
        let mut unproven = kept(&directory).expect("found on a home that takes no write");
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
        assert_eq!(names(dir.path()), [FILE]);
        let counted = injected::syncs_counted();
        unproven
            .proven(&directory)
            .expect("proven at the next change");
        assert_eq!(counted.taken(), 2, "proven again, the first proof failed");
    }
}
