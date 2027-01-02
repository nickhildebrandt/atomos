// SPDX-License-Identifier: Apache-2.0

//! The key that tells what the editor wrote for this user from anything else
//! under its names (decision 0101, "Written whole").
//!
//! A project's directory comes from a repository, so whatever is in it --
//! a journal, a new text beside a file -- may be anyone's: a committed
//! journal whose digests fit the files would otherwise rewrite them on the
//! next read, past every review of the commit. So everything the editor
//! writes there is tagged under a key only the user who runs atomos holds:
//! every name it writes beside a file carries a tag of the write's number
//! ([`JournalKey::identity`]), and every journal ends with a tag of its
//! directory, its write and its text (`Journal::tagged`). What does not
//! hold under the key is not atomos's for this user: recovery leaves it as
//! it is, reads no further, and says so.
//!
//! The tag is atomos's own keyed integrity, in its one construction
//! (D-20270101-1108-6): HMAC-SHA-256 under the key HKDF-SHA-256 derives
//! from the user's key under `atomos edit tag` (`mac::Key::derived`),
//! never under that key itself. A write's name carries a nonce of 96
//! random bits beside its number, which its tag covers, so that no other
//! writer foresees it; the tag there is the MAC's first 128 bits (RFC 2104
//! section 5), as long as the name's tag was before.
//!
//! The key is 32 random bytes from the private generator, in
//! `atomos/journal.key` in the user's state directory as
//! `atomos-directories` finds it -- `$XDG_STATE_HOME`, or
//! `~/.local/state`, each only where it is an absolute path -- made once,
//! at mode `0600`, in a directory at `0700`: written whole under a name of
//! its own and renamed into place where nothing is (`RENAME_NOREPLACE`), so
//! that two commands making it at once end with one key. A key that is a symbolic link, not a
//! regular file of 32 bytes, not the running user's own or open to anyone
//! else -- or one in a directory that is any of these -- is refused, named
//! ([`Refusal`]): the key by the one reader of a key of a fixed length,
//! `atomos_secret::credential::key`, which opens it through no link and
//! judges it by its open descriptor, the directory by its own look. Root
//! keeps its own, under its own home, like any user.

use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use atomos_cryptography::mac;
use atomos_cryptography::policy::keys::KeyKind;
use atomos_cryptography::random;
use atomos_directories::{Base, Directories};
use atomos_secret::{KEY, credential};

use super::Error;

/// The key's file, in the directory atomos keeps its state in.
const FILE: &str = "journal.key";

/// What the key the editor's tags are made under is derived under, from
/// the user's key (D-20270101-1108-6).
const TAG_LABEL: &[u8] = b"atomos edit tag";

/// What a tag of a write's number is made over before the number: no tag
/// of a journal holds as one of a name, nor the other way.
const NAME: &[u8] = b"atomos edit name\0";

/// How long a journal's tag is: HMAC-SHA-256's, whole.
pub(super) const TAG: usize = mac::LENGTH;

/// How long a write's nonce is, in its name: 96 random bits.
const NONCE: usize = 12;

/// How long the tag in a write's name is: the MAC's first 128 bits.
const NAME_TAG: usize = 16;

/// How long what follows a write's number in its name is, in bytes: its
/// nonce and its tag.
const NAMED: usize = NONCE + NAME_TAG;

/// The number that makes each write of the process its own within it; the
/// process's ID makes it its own beside other processes, and the name's
/// random nonce beside every writer at all.
static NUMBERED: AtomicUsize = AtomicUsize::new(0);

/// Why the journal key, or its directory, is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// A symbolic link, which is never followed.
    #[error("it is a symbolic link")]
    Linked,
    /// The key is no regular file, or its directory no directory.
    #[error("it is not a regular file, or its directory not a directory")]
    Irregular,
    /// Another user owns it.
    #[error("it belongs to user {uid}, and atomos runs as user {running}")]
    Owner {
        /// Its owner.
        uid: u32,
        /// The user atomos runs as.
        running: u32,
    },
    /// Its permissions are not its owner's alone.
    #[error("its mode is {mode:04o}, where it is to be {wanted:04o}")]
    Mode {
        /// Its permissions.
        mode: u32,
        /// What they are to be.
        wanted: u32,
    },
    /// A key of another length than 32 bytes.
    #[error("it holds {length} bytes, where a key holds {KEY}")]
    Length {
        /// How many it holds.
        length: u64,
    },
}

/// The key everything the editor writes beside a file is tagged under, by
/// the key derived from it: the running user's own.
pub struct JournalKey(atomos_secret::Key);

impl std::fmt::Debug for JournalKey {
    /// Nothing of the secret.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("JournalKey { .. }")
    }
}

/// What a key could not be read or made for, said as an error.
fn unkeyed(path: &Path, source: std::io::Error) -> Error {
    Error::Unkeyed {
        path: path.display().to_string(),
        source,
    }
}

impl JournalKey {
    /// A key of 32 bytes from the private generator, held in memory alone:
    /// the register's [`KeyKind::EditorJournal`].
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`], where the machine produced no randomness.
    pub fn generated() -> Result<Self, Error> {
        Ok(Self(random::key(KeyKind::EditorJournal)?))
    }

    /// The key its tags are made under: HMAC-SHA-256 under the key
    /// HKDF-SHA-256 derives from this one under [`TAG_LABEL`].
    fn tagging(&self) -> Result<mac::Key, mac::Refused> {
        mac::Key::derived(KeyKind::EditorJournalTag, &self.0, TAG_LABEL)
    }

    /// The tag of `about` under this key, whole.
    pub(super) fn tag(&self, about: &[u8]) -> Result<[u8; TAG], Error> {
        Ok(self.tagging()?.sign(about)?)
    }

    /// Whether `tag` is the tag of `about` under this key, compared in
    /// constant time.
    pub(super) fn holds(&self, tag: &[u8; TAG], about: &[u8]) -> bool {
        self.tagging()
            .and_then(|tagging| tagging.verify::<TAG>(about, tag))
            .unwrap_or(false)
    }

    /// The name of a write of its own, which every name the write gives a
    /// file beside its place carries: `<pid>-<n>-<nonce and tag>`, in
    /// hexadecimal 96 random bits and the first 128 bits of the tag of
    /// `<pid>-<n>` and them under this key, which nobody without the key
    /// makes.
    ///
    /// # Errors
    ///
    /// [`Error::Untaggable`], where no nonce was drawn or no tag made.
    pub fn identity(&self) -> Result<String, Error> {
        // Ordering: Relaxed -- a sequence that makes names unique; the read-modify-write
        // alone yields distinct values, and no other data is published through it.
        let number = format!(
            "{}-{}",
            std::process::id(),
            NUMBERED.fetch_add(1, Ordering::Relaxed)
        );
        let nonce: [u8; NONCE] = random::public_array()?;
        let tag: [u8; NAME_TAG] = self
            .tagging()?
            .sign_truncated(&[NAME, number.as_bytes(), &nonce].concat())?;
        Ok(format!(
            "{number}-{}{}",
            atomos_hexadecimal::encode(nonce),
            atomos_hexadecimal::encode(tag)
        ))
    }

    /// Whether `id`, the name of a write as a name beside a file carries
    /// it, is one [`JournalKey::identity`] gave under this key.
    pub(super) fn owns(&self, id: &[u8]) -> bool {
        let Some((number, named)) = std::str::from_utf8(id)
            .ok()
            .and_then(|id| id.rsplit_once('-'))
        else {
            return false;
        };
        let Ok(named) = atomos_hexadecimal::decode::<[u8; NAMED]>(named) else {
            return false;
        };
        let (nonce, tag) = named.split_at(NONCE);
        self.tagging()
            .and_then(|tagging| {
                tagging
                    .verify_truncated::<NAME_TAG>(&[NAME, number.as_bytes(), nonce].concat(), tag)
            })
            .unwrap_or(false)
    }
}

/// Where the running user's journal key is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keyring {
    /// The key's file; none where nothing says where the user's state is.
    file: Option<PathBuf>,
}

impl Keyring {
    /// The running user's: `atomos/journal.key` in the state directory
    /// `atomos-directories` finds -- `$XDG_STATE_HOME`, or
    /// `$HOME/.local/state`, each only where it is an absolute path, as the
    /// XDG Base Directory Specification says.
    #[must_use]
    pub fn of_user() -> Self {
        Self::under(&Directories::of_this_process())
    }

    /// The key under the state directory of `directories`, where one is
    /// known.
    fn under(directories: &Directories) -> Self {
        Self {
            file: directories
                .base(Base::State)
                .ok()
                .map(|state| state.join("atomos").join(FILE)),
        }
    }

    /// The key in the file `file`.
    #[must_use]
    pub fn at(file: PathBuf) -> Self {
        Self { file: Some(file) }
    }

    /// The key, where it is there; none where it is not, or nothing says
    /// where it would be -- and then nothing was written under it.
    ///
    /// # Errors
    ///
    /// A key, or its directory, refused ([`Error::Key`]), or one that
    /// cannot be read ([`Error::Unkeyed`]).
    pub fn read(&self) -> Result<Option<JournalKey>, Error> {
        let Some(file) = &self.file else {
            return Ok(None);
        };
        let directory = file.parent().unwrap_or(Path::new("/"));
        match std::fs::symlink_metadata(directory) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(unkeyed(directory, error)),
            Ok(metadata) => checked(directory, &metadata)?,
        }
        // A path that names no file -- `..`, `/` -- or none in UTF-8 names
        // no key a credential's reader can be asked for.
        let Some(name) = file.file_name().and_then(std::ffi::OsStr::to_str) else {
            return Err(unkeyed(file, std::io::ErrorKind::InvalidInput.into()));
        };
        let access = credential::Access {
            group: 0,
            owner: Some(atomos_syscall::process::geteuid().as_raw()),
        };
        match credential::key(Some(directory), name, access) {
            Ok(key) => Ok(Some(JournalKey(key))),
            Err(credential::Error::Absent { .. }) => Ok(None),
            Err(error) => Err(unopened(file, error)),
        }
    }

    /// The key, made where it is not there yet.
    ///
    /// # Errors
    ///
    /// Nothing that says where the user's state is ([`Error::Stateless`]),
    /// a key or its directory refused ([`Error::Key`]), one that cannot
    /// be read or made ([`Error::Unkeyed`]), or no randomness to make it of
    /// ([`Error::Unmade`]).
    pub fn made(&self) -> Result<JournalKey, Error> {
        if let Some(key) = self.read()? {
            return Ok(key);
        }
        // The one reason a state directory is not known.
        let stateless = || Error::Stateless(atomos_directories::Error::Homeless(Base::State));
        let file = self.file.as_ref().ok_or_else(stateless)?;
        let directory = file.parent().unwrap_or(Path::new("/"));
        made_directory(directory)?;
        let key = JournalKey::generated()?;
        placed(&key, file).map_err(|error| unkeyed(file, error))?;
        let made = self.read()?;
        made.ok_or_else(|| unkeyed(file, std::io::ErrorKind::NotFound.into()))
    }
}

/// `key` made `file`, its owner's alone to read and write, whole and on
/// the disk, where nothing is there -- where another command made one
/// first, theirs is the key, and nothing of this one is left
/// ([`atomos_syscall_process::replacement::replace`], never replacing).
fn placed(key: &JournalKey, file: &Path) -> Result<(), std::io::Error> {
    match atomos_syscall_process::replacement::replace(
        file,
        atomos_syscall_process::replacement::Attributes::mode(0o600),
        atomos_syscall_process::replacement::Existing::Refused,
        |mut made| made.write_all(key.0.expose_secret()),
    ) {
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        placed => placed,
    }
}

/// The directory `directory`, made at `0700` where it is not there, its
/// parents as the XDG specification makes the state directory.
fn made_directory(directory: &Path) -> Result<(), Error> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder
        .create(directory)
        .map_err(|error| unkeyed(directory, error))?;
    let metadata =
        std::fs::symlink_metadata(directory).map_err(|error| unkeyed(directory, error))?;
    checked(directory, &metadata)
}

/// The refusal `why` of `path`, said as an error.
fn refused(path: &Path, why: Refusal) -> Error {
    Error::Key {
        path: path.display().to_string(),
        why,
    }
}

/// The key's file at `file` refused, as the one reader of a key refused
/// it (`atomos_secret::credential::key`): each of its refusals said as the
/// key's own, and what it could not read as a key that could not be read.
fn unopened(file: &Path, error: credential::Error) -> Error {
    let why = match error {
        credential::Error::Linked { .. } => Refusal::Linked,
        credential::Error::Irregular { .. } => Refusal::Irregular,
        credential::Error::Owned { uid, owner, .. } => Refusal::Owner {
            uid,
            running: owner,
        },
        credential::Error::Exposed { mode, .. } | credential::Error::Shared { mode, .. } => {
            Refusal::Mode {
                mode,
                wanted: 0o600,
            }
        }
        credential::Error::Length { length, .. } => Refusal::Length { length },
        credential::Error::Unread { source, .. } => return unkeyed(file, source),
        // A key that held more than its descriptor said: the reader's own
        // word, kept beneath.
        error => return unkeyed(file, std::io::Error::other(error)),
    };
    refused(file, why)
}

/// `metadata`, of `directory`, held to what the key's directory is: a
/// directory of the running user's, at no mode that opens it to anyone
/// else.
fn checked(directory: &Path, metadata: &std::fs::Metadata) -> Result<(), Error> {
    let running = atomos_syscall::process::geteuid().as_raw();
    let mode = metadata.mode() & 0o7777;
    if metadata.is_symlink() {
        Err(refused(directory, Refusal::Linked))
    } else if !metadata.is_dir() {
        Err(refused(directory, Refusal::Irregular))
    } else if metadata.uid() != running {
        Err(refused(
            directory,
            Refusal::Owner {
                uid: metadata.uid(),
                running,
            },
        ))
    } else if mode & 0o077 != 0 {
        Err(refused(
            directory,
            Refusal::Mode {
                mode,
                wanted: 0o700,
            },
        ))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::path::{Path, PathBuf};

    use atomos_cryptography::mac;
    use atomos_directories::{Directories, Variable};
    use atomos_secret::credential;

    use super::{JournalKey, Keyring, Refusal, TAG, checked};
    use crate::Error;

    /// A state directory of the test's own.
    fn state() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-edit-key-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// What is in `directory`, by name, in order.
    fn names(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(directory)
            .expect("read")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// The permissions of what is at `path`.
    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path).expect("there").mode() & 0o7777
    }

    /// The bytes of `key`, as a test compares two.
    fn bytes(key: &JournalKey) -> [u8; 32] {
        *key.0.expose_secret()
    }

    /// Verifies: REQ-CONFIG-735; D-20270101-1108-6, decision 0101 ("Written
    /// whole"). Technique: known answer. Oracle: an independent
    /// computation, Python's standard `hmac` and `hashlib` (HKDF-SHA-256 of
    /// RFC 5869 with no salt, then HMAC-SHA-256), of the key `[7; 32]`: a
    /// journal's tag and a write's name are HMAC-SHA-256 under the key
    /// derived under `atomos edit tag`, never under the user's key itself;
    /// a name's tag is the MAC's first 128 bits, and a name changed in one
    /// digit is no write's.
    #[test]
    fn the_editor_s_tags_are_hmac_sha256_under_a_key_derived_by_its_label() {
        let key = JournalKey(atomos_secret::SecretBox::new(Box::new([7; 32])));
        let about = b"atomos edit journal\0/p\x001-1-x\0text\n";
        let tag = key.tag(about).expect("tagged");
        assert_eq!(
            atomos_hexadecimal::encode(tag),
            "d000c0460abf58f65af786e60c4f1565c85353b5b9f0e55b069b955fbc8cc0ae"
        );
        assert!(key.holds(&tag, about));
        let itself: [u8; TAG] = mac::Key::new(&key.0)
            .and_then(|itself| itself.sign(about))
            .expect("signed");
        assert_eq!(
            atomos_hexadecimal::encode(itself),
            "09ed04ed804ee0174855a3e12b14f85c6717a98de97e26abc3fdbc4794f6894b"
        );
        assert!(!key.holds(&itself, about));
        let name = "1-2-000102030405060708090a0bd085b61e405a322ddfe1ebc59cd5c4a5";
        assert!(key.owns(name.as_bytes()));
        assert!(!key.owns(name.replace("1-2-", "1-3-").as_bytes()));
        assert!(!key.owns(name.replace("c4a5", "c4a4").as_bytes()));
    }

    #[test]
    fn the_key_is_made_once_private_and_read_back_the_same() {
        let state = state();
        let file = state.path().join("state/atomos/journal.key");
        let keyring = Keyring::at(file.clone());
        // Nothing there: no key, and none made by asking.
        assert!(keyring.read().expect("nothing").is_none());
        assert!(!state.path().join("state").exists());
        let made = keyring.made().expect("made");
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(file.parent().expect("a directory")), 0o700);
        assert_eq!(std::fs::metadata(&file).expect("there").len(), 32);
        assert_eq!(names(file.parent().expect("a directory")), ["journal.key"]);
        let again = keyring.made().expect("read");
        assert_eq!(bytes(&made), bytes(&again));
        assert_eq!(
            bytes(&keyring.read().expect("read").expect("there")),
            bytes(&made)
        );
        assert_ne!(
            bytes(&JournalKey::generated().expect("a key")),
            bytes(&made)
        );
        // Nothing of it printed.
        assert_eq!(format!("{made:?}"), "JournalKey { .. }");
        // Read at 0400 too, which opens it to nobody else either.
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test narrows the key it just made"
        )]
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o400)).expect("mode");
        assert_eq!(
            bytes(&keyring.read().expect("read").expect("there")),
            bytes(&made)
        );
    }

    #[test]
    fn a_key_made_second_is_not_the_key_and_leaves_nothing() {
        let state = state();
        let keyring = Keyring::at(state.path().join("atomos/journal.key"));
        let first = keyring.made().expect("made");
        let second = JournalKey::generated().expect("a key");
        super::placed(&second, &state.path().join("atomos/journal.key")).expect("placed second");
        assert_eq!(
            bytes(&keyring.read().expect("read").expect("there")),
            bytes(&first)
        );
        assert_eq!(names(&state.path().join("atomos")), ["journal.key"]);
    }

    #[test]
    fn a_key_that_is_not_the_user_s_alone_is_refused_named() {
        let state = state();
        let directory = state.path().join("atomos");
        let file = directory.join("journal.key");
        let keyring = Keyring::at(file.clone());
        keyring.made().expect("made");
        let refused = |keyring: &Keyring, path: &Path, why: Refusal| {
            for error in [
                keyring.read().expect_err("refused"),
                keyring.made().expect_err("refused"),
            ] {
                let said = atomos_error::said(&error);
                assert!(
                    matches!(&error, Error::Key { path: at, why: found }
                        if Path::new(at) == path && *found == why),
                    "{said}"
                );
                assert!(said.contains("0600"), "{said}");
            }
        };
        // Open to its group, or to others; too short; a link to a key; a
        // directory.
        for mode in [0o640, 0o604] {
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test opens its own key to its group to provoke a refusal"
            )]
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).expect("mode");
            refused(
                &keyring,
                &file,
                Refusal::Mode {
                    mode,
                    wanted: 0o600,
                },
            );
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes the key it just made again"
        )]
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("mode");
        let key = std::fs::read(&file).expect("read");
        std::fs::write(&file, &key[..31]).expect("written");
        refused(&keyring, &file, Refusal::Length { length: 31 });
        std::fs::remove_file(&file).expect("removed");
        let elsewhere = state.path().join("elsewhere");
        std::fs::write(&elsewhere, &key).expect("written");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test gives the key it just wrote its private mode"
        )]
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o600)).expect("mode");
        std::os::unix::fs::symlink(&elsewhere, &file).expect("linked");
        refused(&keyring, &file, Refusal::Linked);
        std::fs::remove_file(&file).expect("removed");
        std::fs::create_dir(&file).expect("made");
        refused(&keyring, &file, Refusal::Irregular);
        std::fs::remove_dir(&file).expect("removed");
        // Its directory open to others, a link, or a file.
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens the directory it just made to provoke a refusal"
        )]
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).expect("mode");
        refused(
            &keyring,
            &directory,
            Refusal::Mode {
                mode: 0o755,
                wanted: 0o700,
            },
        );
        let linked = Keyring::at(state.path().join("linked/journal.key"));
        std::os::unix::fs::symlink(&directory, state.path().join("linked")).expect("linked");
        refused(&linked, &state.path().join("linked"), Refusal::Linked);
        let filed = Keyring::at(elsewhere.join("journal.key"));
        refused(&filed, &elsewhere, Refusal::Irregular);
    }

    #[test]
    fn a_key_another_user_owns_is_refused() {
        // Its directory: root's own where the test runs as somebody else;
        // where it runs as root, one given to nobody.
        let state = state();
        let running = atomos_syscall::process::geteuid().as_raw();
        let path = if running == 0 {
            let path = state.path().join("given");
            std::fs::create_dir(&path).expect("made");
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test gives the directory it just made to another user"
            )]
            std::os::unix::fs::chown(&path, Some(65_534), Some(65_534)).expect("given away");
            path
        } else {
            PathBuf::from("/etc")
        };
        let metadata = std::fs::symlink_metadata(&path).expect("there");
        let error = checked(&path, &metadata).expect_err("refused");
        assert!(
            matches!(&error, Error::Key { why: Refusal::Owner { uid, running: by }, .. }
                if *uid == metadata.uid() && *by == running),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            atomos_error::said(&error).contains(&format!(
                "belongs to user {}, and atomos runs as user {running}",
                metadata.uid()
            )),
            "{}",
            atomos_error::said(&error)
        );
        // The key itself, as the one reader of a key refuses another's:
        // said as the key's own refusal, of the key's file.
        let file = state.path().join("journal.key");
        let error = super::unopened(
            &file,
            credential::Error::Owned {
                name: "journal.key".to_owned(),
                uid: 65_534,
                owner: running,
            },
        );
        assert!(
            matches!(&error, Error::Key { path, why: Refusal::Owner { uid: 65_534, running: by } }
                if Path::new(path) == file && *by == running),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_key_that_cannot_be_read_or_made_is_said() {
        let state = state();
        // Its directory below a file.
        let file = state.path().join("file");
        std::fs::write(&file, "x").expect("written");
        let below = Keyring::at(file.join("atomos/journal.key"));
        for error in [
            below.read().expect_err("unread"),
            below.made().expect_err("unmade"),
        ] {
            assert!(
                matches!(&error, Error::Unkeyed { path, .. } if path.ends_with("file/atomos")),
                "{}",
                atomos_error::said(&error)
            );
        }
        // A name longer than a file's may be, or a path that names no
        // file: a key the reader cannot open, its word kept beneath.
        let directory = state.path().join("atomos");
        std::fs::create_dir(&directory).expect("made");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes the directory it just made"
        )]
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).expect("mode");
        let long = directory.join("k".repeat(256));
        let error = Keyring::at(long.clone()).read().expect_err("unread");
        assert!(
            matches!(&error, Error::Unkeyed { path, source }
                if Path::new(path) == long && source.raw_os_error() == Some(36)),
            "{}",
            atomos_error::said(&error)
        );
        let unnamed = directory.join("..");
        let error = Keyring::at(unnamed.clone()).read().expect_err("unread");
        assert!(
            matches!(&error, Error::Unkeyed { path, source }
                if Path::new(path) == unnamed
                    && source.kind() == std::io::ErrorKind::InvalidInput),
            "{}",
            atomos_error::said(&error)
        );
        // A key that held more than its descriptor said, as the one reader
        // of a key says it: the reader's word kept beneath.
        let file = directory.join("journal.key");
        let error = super::unopened(
            &file,
            credential::Error::Grown {
                name: "journal.key".to_owned(),
            },
        );
        assert!(
            matches!(&error, Error::Unkeyed { path, .. } if Path::new(path) == file),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            atomos_error::said(&error).ends_with("holds more than its descriptor said"),
            "{}",
            atomos_error::said(&error)
        );
        // A directory nobody may write to; root writes to it all the same.
        let closed = state.path().join("closed");
        std::fs::create_dir(&closed).expect("made");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes the directory it just made to provoke a refusal"
        )]
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o500)).expect("mode");
        let made = Keyring::at(closed.join("journal.key")).made();
        let root = atomos_syscall::process::geteuid().is_root();
        assert_eq!(made.is_ok(), root);
        assert!(
            made.as_ref().is_ok()
                || matches!(&made, Err(Error::Unkeyed { path, .. }) if path.ends_with("journal.key")),
            "{:?}",
            made.as_ref().err().map(|error| atomos_error::said(error))
        );
        // Nor can its directory be made there.
        let made = Keyring::at(closed.join("atomos/journal.key")).made();
        assert_eq!(made.is_ok(), root);
        assert!(
            made.as_ref().is_ok()
                || matches!(&made, Err(Error::Unkeyed { path, .. }) if path.ends_with("closed/atomos")),
            "{:?}",
            made.as_ref().err().map(|error| atomos_error::said(error))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens its own directory again for cleanup"
        )]
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).expect("mode");
        assert_eq!(names(&closed).len(), 2 * usize::from(root));
    }

    #[test]
    fn the_key_is_where_the_xdg_base_directories_say_or_nowhere() {
        let at = |path: &str| Keyring::at(PathBuf::from(path));
        let under = |state: &str, home: &str| {
            Keyring::under(&Directories::of(|variable| match variable {
                Variable::StateHome => Some(state.into()),
                Variable::Home => Some(home.into()),
                _ => None,
            }))
        };
        assert_eq!(under("/s", "/h"), at("/s/atomos/journal.key"));
        // A path that is not absolute says nothing.
        assert_eq!(under("s", "/h"), at("/h/.local/state/atomos/journal.key"));
        let nowhere = under("", "h");
        assert_eq!(nowhere, Keyring { file: None });
        // Nowhere, nothing was written, and nothing can be.
        assert!(nowhere.read().expect("nothing").is_none());
        let error = nowhere.made().expect_err("nowhere");
        assert_eq!(
            atomos_error::said(&error),
            "atomos keeps the key it tags what it writes beside a file with in the user's state \
             directory, and knows none: neither XDG_STATE_HOME nor HOME names an absolute path"
        );
        assert_eq!(
            Keyring::of_user(),
            Keyring::under(&Directories::of_this_process())
        );
    }

    /// The variable that names the state directory a key maker a test
    /// starts makes the key in: set, the test below is that maker.
    const MAKER: &str = "ATOMOS_EDIT_KEY_MAKER";

    /// The key made in `state`, once told to go -- the end of its input,
    /// which the test closes for every maker at once -- and the digest of
    /// it written to a file of the process's own there.
    fn made_in(state: Option<PathBuf>) {
        let Some(state) = state else {
            return;
        };
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut Vec::new()).expect("told to go");
        let key = Keyring::at(state.join("atomos/journal.key"))
            .made()
            .expect("made");
        let digest = atomos_cryptography::digest::content(&bytes(&key));
        std::fs::write(
            state.join(format!("made.{}", std::process::id())),
            atomos_hexadecimal::encode(digest),
        )
        .expect("written");
    }

    #[test]
    fn the_key_maker_a_test_starts_runs_only_where_it_is_asked_to() {
        made_in(std::env::var_os(MAKER).map(PathBuf::from));
    }

    #[test]
    fn commands_that_make_the_key_at_once_end_with_one() {
        let state = state();
        let mut makers: Vec<std::process::Child> = (0..8)
            .map(|_| {
                atomos_testkit::run::command(std::env::current_exe().expect("a test"))
                    .args([
                        "--exact",
                        "key::tests::the_key_maker_a_test_starts_runs_only_where_it_is_asked_to",
                        "--test-threads=1",
                    ])
                    .env(MAKER, state.path())
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .expect("a maker")
            })
            .collect();
        // Told to go, every one at once.
        for maker in &mut makers {
            drop(maker.stdin.take());
        }
        for mut maker in makers {
            assert!(maker.wait().expect("ended").success());
        }
        let key = Keyring::at(state.path().join("atomos/journal.key"))
            .read()
            .expect("read")
            .expect("made");
        let digest = atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes(&key)));
        let made: Vec<String> = names(state.path())
            .iter()
            .filter(|name| name.starts_with("made."))
            .map(|name| std::fs::read_to_string(state.path().join(name)).expect("read"))
            .collect();
        assert_eq!(made, vec![digest; 8]);
        // Nothing left of the ones that came second.
        assert_eq!(names(&state.path().join("atomos")), ["journal.key"]);
    }
}
