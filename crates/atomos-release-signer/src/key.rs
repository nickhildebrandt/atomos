// SPDX-License-Identifier: Apache-2.0

//! The release key, as its signer opens it: a file the owner keeps (the
//! owner, 2026-12-23 06:52, D-20261223-0652-2) holding the 32-byte seed of
//! Q-410's composite, ML-DSA-87 with ECDSA P-384
//! ([`atomos_cryptography::signature`]).
//!
//! The file lies on the owner's signing computer at one path, root's
//! alone, and its
//! unit (`ci/jobs/atomos-release-sign.service`) has systemd load it by
//! `LoadCredential=` into the unit's own credentials directory: the manager
//! reads it, and the signer, a dynamic user of its own, sees only that copy
//! ([`CREDENTIAL`]). The manager makes that copy the unit's alone whatever
//! the file the owner keeps allows, so the signer looks at both: it refuses
//! a key whose file -- named to it as its unit's `LoadCredential=` names it
//! -- is a link, no regular file, not root's ([`OWNER`]) or open to any
//! other than its owner, a copy that is a link, no regular file or open to
//! more than the manager makes it open to ([`COPY_GROUP`]), or either that
//! is not exactly a seed; reads the seed
//! straight into memory that is wiped when it goes ([`atomos_secret::Key`]);
//! and never copies, prints or logs it. It holds the key only while it
//! signs: the program ends after one request.

use std::fs;
use std::io::Read as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use atomos_cryptography::signature::{SigningKey, Unmade};
use atomos_secret::Key;

/// The credential's name, under `$CREDENTIALS_DIRECTORY`.
pub const CREDENTIAL: &str = "atomos-release-key";

/// Whose the file the owner keeps must be: root's, the one account the
/// manager loads credentials as, so that no login and no service account
/// -- the owner's own login among them -- can read or replace it.
pub const OWNER: u32 = 0;

/// What the manager's copy of the key may be open to beyond its owner:
/// reading by its group, and nothing else. systemd writes a credential root's,
/// mode 0400, and, for a unit that runs as another user -- the signer's, a
/// dynamic user -- grants that user reading by an access control list, whose
/// mask the group's bits then show: the copy reads 0440, `-r--r-----+`
/// (systemd 257, `LoadCredential=`; seen on a deployed signer, 2026-12-27);
/// where the file system takes no such list, systemd gives the copy the
/// unit's group and 0440 instead. Either way the group's bits name the unit
/// alone, in a directory that is the unit's alone. The group's writing and
/// executing and every bit of others' stay refused, as for the file the
/// owner keeps.
pub const COPY_GROUP: u32 = 0o040;

/// The seed's length: the composite's key comes from 32 bytes alone (RFC
/// 10073 section 3.3, as `atomos_cryptography::signature` derives it).
pub const SEED: u64 = 32;

/// Why the release key was not opened.
#[derive(Debug, thiserror::Error)]
pub enum Unopened {
    /// The file could not be opened or read.
    #[error(
        "the release key {} could not be read: the signer's unit loads it by LoadCredential= from the file the owner keeps",
        path.display()
    )]
    Unread {
        /// Where.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// Not a regular file.
    #[error("the release key {} is no regular file", path.display())]
    Irregular {
        /// Where.
        path: PathBuf,
    },
    /// Readable or writable by others than its owner.
    #[error(
        "the release key {} is open to others than its owner (mode {mode:04o}): it is refused, and is to be made 0600, or 0400, and checked for a leak",
        path.display()
    )]
    Exposed {
        /// Where.
        path: PathBuf,
        /// Its permissions.
        mode: u32,
    },
    /// Not root's.
    #[error(
        "the release key {} is the account {uid}'s, where it is root's alone ({OWNER}): any other account that owns it can read or replace it",
        path.display()
    )]
    Owned {
        /// Where.
        path: PathBuf,
        /// Whose it is.
        uid: u32,
    },
    /// Not a seed's length.
    #[error("the release key {} holds {length} bytes, where a seed is {SEED}", path.display())]
    Length {
        /// Where.
        path: PathBuf,
        /// Its length.
        length: u64,
    },
    /// The composite's key was not made from it.
    #[error(transparent)]
    Unmade(#[from] Unmade),
}

/// The file the owner keeps, `source`, held to the key's rule: there, not a
/// link, a regular file, `owner`'s -- [`OWNER`] where the signer runs --,
/// no other's to read or write, a seed's length. Its
/// copy is the manager's, made the unit's alone whatever the file allows,
/// so the file itself is looked at: never opened, its metadata alone, which
/// the unit may read where it may not read the file.
///
/// # Errors
///
/// [`Unopened`]: the file not there, a link or no regular file, another
/// account's, open to others, or not a seed's length.
pub fn kept(source: &Path, owner: u32) -> Result<(), Unopened> {
    let metadata = fs::symlink_metadata(source).map_err(|error| Unopened::Unread {
        path: source.to_owned(),
        source: error,
    })?;
    if !metadata.file_type().is_file() {
        return Err(Unopened::Irregular {
            path: source.to_owned(),
        });
    }
    if metadata.uid() != owner {
        return Err(Unopened::Owned {
            path: source.to_owned(),
            uid: metadata.uid(),
        });
    }
    let mode = metadata.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(Unopened::Exposed {
            path: source.to_owned(),
            mode,
        });
    }
    if metadata.size() != SEED {
        return Err(Unopened::Length {
            path: source.to_owned(),
            length: metadata.size(),
        });
    }
    Ok(())
}

/// The release key: the file the owner keeps, `source`, held to the key's
/// rule ([`kept`], its owner `owner`), and its copy in `directory`, the
/// unit's credentials directory, read.
///
/// # Errors
///
/// [`Unopened`]: either file not there or not read, a link or not regular,
/// the file another account's, open to others, or not a seed.
pub fn opened(source: &Path, owner: u32, directory: &Path) -> Result<SigningKey, Unopened> {
    kept(source, owner)?;
    let path = directory.join(CREDENTIAL);
    if fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return Err(Unopened::Irregular { path });
    }
    let unread = |error| Unopened::Unread {
        path: path.clone(),
        source: error,
    };
    let mut file = fs::File::open(&path).map_err(unread)?;
    let metadata = file.metadata().map_err(unread)?;
    if !metadata.file_type().is_file() {
        return Err(Unopened::Irregular { path });
    }
    let mode = metadata.permissions().mode() & 0o7777;
    if mode & 0o077 & !COPY_GROUP != 0 {
        return Err(Unopened::Exposed { path, mode });
    }
    if metadata.size() != SEED {
        return Err(Unopened::Length {
            path,
            length: metadata.size(),
        });
    }
    // The copy is the manager's, in the unit's own credentials directory,
    // which nothing writes while the unit runs: its length, read above, is
    // the length read.
    let mut read = Ok(());
    let seed = Key::init_with_mut(|seed| read = file.read_exact(seed));
    read.map_err(unread)?;
    Ok(SigningKey::from_seed(&seed)?)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::path::Path;

    use super::{CREDENTIAL, Unopened, opened as opened_by};

    /// The account the tests run as, which owns the files they make: the
    /// owner the tests hold the key to, as the signer holds it to root.
    fn mine(path: &Path) -> u32 {
        fs::metadata(path).expect("there").uid()
    }

    /// The key opened as the signer opens it, its file held to be the
    /// test's own account's.
    fn opened(
        source: &Path,
        directory: &Path,
    ) -> Result<atomos_cryptography::signature::SigningKey, Unopened> {
        opened_by(source, mine(directory), directory)
    }

    /// The key `bytes` opened from a file the owner keeps at `kept` and
    /// its copy at `copy`, the copy's mode as the manager makes it or not.
    fn kept_and_copied(bytes: &[u8], kept: u32, copy: u32) -> Result<String, Unopened> {
        let directory = tempfile::tempdir().expect("a directory");
        let source = directory.path().join("release-key");
        fs::write(&source, bytes).expect("written");
        fs::set_permissions(&source, fs::Permissions::from_mode(kept)).expect("mode");
        let credentials = directory.path().join("credentials");
        fs::create_dir(&credentials).expect("made");
        let path = credentials.join(CREDENTIAL);
        fs::write(&path, bytes).expect("written");
        fs::set_permissions(&path, fs::Permissions::from_mode(copy)).expect("mode");
        opened(&source, &credentials).map(|key| key.public().fingerprint().to_string())
    }

    fn with(bytes: &[u8], mode: u32) -> Result<String, Unopened> {
        kept_and_copied(bytes, mode, mode)
    }

    /// Verifies: REQ-SIGN-203. Technique: partition. Oracle: RFC 10073 section
    /// 3.3 as signature.rs derives a key.
    #[test]
    fn a_seed_of_the_owner_s_alone_opens_the_same_key_every_time() {
        // Specification (D-20261223-0652-2; RFC 10073 section 3.3 as
        // signature.rs derives it): the key is the seed's, the same key for
        // the same seed, whether the file is 0600 or 0400.
        let first = with(&[7; 32], 0o600).expect("opened");
        assert_eq!(with(&[7; 32], 0o400).expect("opened"), first);
        assert_ne!(with(&[8; 32], 0o600).expect("opened"), first);
    }

    /// Verifies: REQ-SIGN-203. Technique: partition, boundary. Oracle: the
    /// owner's rule (D-20261223-0652-2).
    #[test]
    fn a_key_open_to_others_or_not_a_seed_is_refused() {
        // Partition: each group and other bit, and lengths about 32
        // (boundary); the owner's rule: refused when others can read it.
        for mode in [0o640, 0o604, 0o620, 0o602, 0o644, 0o660] {
            assert!(
                matches!(with(&[7; 32], mode), Err(Unopened::Exposed { mode: m, .. }) if m == mode),
                "{mode:o}"
            );
        }
        for length in [0, 31, 33, 64] {
            assert!(
                matches!(with(&vec![7; length], 0o600), Err(Unopened::Length { length: l, .. }) if l == length as u64),
                "{length}"
            );
        }
        let said = atomos_error::said(&with(&[7; 32], 0o644).expect_err("refused"));
        assert!(said.contains("mode 0644"), "{said}");
    }

    /// Verifies: REQ-SIGN-203. Technique: partition. Oracle: systemd.exec(5),
    /// `LoadCredential=`: the copy is the unit's alone, 0400, or 0440 where
    /// an access control list grants the unit's user, whatever the file
    /// allows.
    #[test]
    fn a_key_file_open_to_others_is_refused_though_its_copy_is_the_unit_s_alone() {
        // Partition: the file the owner keeps open to its group or others,
        // its copy 0400 as the manager makes it; and the other way round:
        // the copy 0440, as systemd makes it for a dynamic user (the
        // deployed pair, 2026-12-27: `-r--r-----+`, refused until then, so
        // that the signer never signed), opens; a copy open to more does
        // not.
        for mode in [0o640, 0o644, 0o604, 0o660] {
            let refused = kept_and_copied(&[7; 32], mode, 0o400).expect_err("refused");
            assert!(
                matches!(&refused, Unopened::Exposed { path, mode: m } if *m == mode && path.ends_with("release-key")),
                "{mode:o}: {refused:?}"
            );
        }
        for copy in [0o400, 0o440] {
            assert!(kept_and_copied(&[7; 32], 0o600, copy).is_ok(), "{copy:o}");
        }
        for copy in [0o444, 0o404, 0o460, 0o450, 0o442, 0o660] {
            assert!(
                matches!(
                    kept_and_copied(&[7; 32], 0o600, copy),
                    Err(Unopened::Exposed { mode, .. }) if mode == copy
                ),
                "{copy:o}"
            );
        }
    }

    /// Verifies: REQ-SIGN-203. Technique: boundary. Oracle: the key
    /// module's refusals.
    #[test]
    fn a_copy_that_is_not_a_seed_is_refused_though_the_file_is_one() {
        // Boundary about 32 bytes of the copy, the file the owner keeps a
        // seed: the copy is read, and held to a seed's length, itself.
        for length in [31, 33] {
            let directory = tempfile::tempdir().expect("a directory");
            let source = directory.path().join("release-key");
            fs::write(&source, [7; 32]).expect("written");
            fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).expect("mode");
            let copy = directory.path().join(CREDENTIAL);
            fs::write(&copy, vec![7; length]).expect("written");
            fs::set_permissions(&copy, fs::Permissions::from_mode(0o400)).expect("mode");
            assert!(
                matches!(
                    opened(&source, directory.path()),
                    Err(Unopened::Length { path, length: l }) if path == copy && l == length as u64
                ),
                "{length}"
            );
        }
    }

    /// Verifies: REQ-SIGN-203. Technique: partition. Oracle: the key
    /// module's refusals.
    #[test]
    fn a_key_file_that_is_a_link_is_refused_and_never_followed() {
        // Partition: the file the owner keeps a link to a seed of 0600; the
        // copy a link to one.
        let directory = tempfile::tempdir().expect("a directory");
        let seed = directory.path().join("seed");
        fs::write(&seed, [7; 32]).expect("written");
        fs::set_permissions(&seed, fs::Permissions::from_mode(0o600)).expect("mode");
        let source = directory.path().join("release-key");
        std::os::unix::fs::symlink(&seed, &source).expect("linked");
        let credentials = directory.path().join("credentials");
        fs::create_dir(&credentials).expect("made");
        assert!(matches!(
            opened(&source, &credentials),
            Err(Unopened::Irregular { path }) if path == source
        ));
        std::os::unix::fs::symlink(&seed, credentials.join(CREDENTIAL)).expect("linked");
        assert!(matches!(
            opened(&seed, &credentials),
            Err(Unopened::Irregular { path }) if path == credentials.join(CREDENTIAL)
        ));
    }

    /// Verifies: REQ-SIGN-203. Technique: state partition. Oracle: the key
    /// module's refusals.
    #[test]
    fn a_key_that_is_not_there_or_no_file_is_refused() {
        // State partition: missing, a directory in its place.
        let directory = tempfile::tempdir().expect("a directory");
        let source = directory.path().join("release-key");
        assert!(matches!(
            opened(&source, directory.path()),
            Err(Unopened::Unread { path, .. }) if path == source
        ));
        fs::write(&source, [7; 32]).expect("written");
        fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).expect("mode");
        assert!(matches!(
            opened(&source, directory.path()),
            Err(Unopened::Unread { path, .. }) if path == directory.path().join(CREDENTIAL)
        ));
        fs::create_dir(directory.path().join(CREDENTIAL)).expect("made");
        fs::set_permissions(
            directory.path().join(CREDENTIAL),
            fs::Permissions::from_mode(0o700),
        )
        .expect("mode");
        assert!(matches!(
            opened(&source, directory.path()),
            Err(Unopened::Irregular { .. })
        ));
    }

    /// Verifies: REQ-SIGN-203. Technique: partition -- the file the owner
    /// keeps its owner's, another account's. Oracle: the key's rule, root's
    /// alone (docs/releases.md, "The release key").
    #[test]
    fn a_key_file_of_another_account_is_refused_though_its_mode_is_its_owner_s_alone() {
        let directory = tempfile::tempdir().expect("a directory");
        let source = directory.path().join("release-key");
        fs::write(&source, [7; 32]).expect("written");
        fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).expect("mode");
        let copy = directory.path().join(CREDENTIAL);
        fs::write(&copy, [7; 32]).expect("written");
        fs::set_permissions(&copy, fs::Permissions::from_mode(0o400)).expect("mode");
        let owner = mine(&source);
        assert!(opened_by(&source, owner, directory.path()).is_ok());
        let other = owner.wrapping_add(1);
        let refused = opened_by(&source, other, directory.path()).expect_err("refused");
        assert!(
            matches!(&refused, Unopened::Owned { path, uid } if path == &source && *uid == owner),
            "{refused:?}"
        );
        let said = atomos_error::said(&refused);
        assert!(said.contains("root's alone (0)"), "{said}");
        assert_eq!(super::OWNER, 0, "root");
    }
}
