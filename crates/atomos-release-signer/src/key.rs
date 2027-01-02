// SPDX-License-Identifier: Apache-2.0

//! The release key, as the owner's command opens it: a file he keeps on his
//! own computer, or on a medium he keeps there (the owner, 2026-12-23
//! 06:52 and 2026-12-29 11:42, D-20261223-0652-2, D-20261229-1147-8),
//! holding the 32-byte seed of Q-410's composite, ML-DSA-87 with ECDSA
//! P-384 ([`atomos_cryptography::signature`]).
//!
//! The command runs as his own account, and the file is that account's:
//! no root, no service and no other account reads it for him, and none is
//! asked to. It is read through atomos-secret's one reader of a key of a
//! fixed length ([`atomos_secret::credential::key`]): opened without
//! following a link at its name and without waiting on a named pipe, and
//! judged on the descriptor that was opened -- a regular file, the
//! account's that runs the command, no bit for its group or for others,
//! exactly a seed's length -- then read straight into memory that is wiped
//! when it goes. The command never copies, prints or logs it, and holds it
//! only while it signs: it ends after one request.

use std::path::{Path, PathBuf};

use atomos_cryptography::signature::{SigningKey, Unmade};
use atomos_secret::credential::{self, Access};

/// The seed's length: the composite's key comes from 32 bytes alone (RFC
/// 10073 section 3.3, as `atomos_cryptography::signature` derives it).
pub const SEED: usize = 32;

/// Whom the key's file may be open to beside its owner: nobody. No bit of
/// its group's, none of others' -- `0600` or `0400`.
pub const KEPT: Access = Access {
    group: 0,
    owner: None,
};

atomos_error::error! {
    /// Why the release key was not opened.
    #[derive(Debug)]
    pub enum Unopened {
        /// The command runs as root, whom no file of the owner's is to be
        /// opened by: the key is his own account's, and the command is his.
        #[error(
            "the release key is opened only by the owner's own account, never by root: run the command as your own account, which owns the key's file"
        )]
        Root,
        /// The path names no file in a directory: it ends in `/`, `.` or `..`,
        /// or its name is no text, which the one reader of a key takes a name
        /// as.
        #[error("{} names no file of a key", path.display())]
        Unnamed {
            /// The path as given.
            path: PathBuf,
        },
        /// The file is no key of the owner's: not there, a link, no regular
        /// file, another account's, open to others, not a seed's length, or
        /// not read -- the reader's own refusal, with every cause under it.
        #[error("the release key {} is refused", path.display())]
        Refused {
            /// Where.
            path: PathBuf,
            /// Why, as the one reader of a key said it.
            #[source]
            source: credential::Error,
        },
        /// The composite's key was not made from the seed.
        #[error(transparent)]
        Unmade(#[from] Unmade),
    }
}

/// The release key in the file `path`, `owner`'s -- the account that runs
/// the command, which is never root ([`Unopened::Root`]) -- held to the
/// key's rule ([`KEPT`]) and read.
///
/// # Errors
///
/// [`Unopened`]: run as root, a path that names no file, or a file the
/// one reader of a key refuses, each with its cause.
pub fn opened(path: &Path, owner: u32) -> Result<SigningKey, Unopened> {
    if owner == 0 {
        return Err(Unopened::Root);
    }
    let unnamed = || Unopened::Unnamed {
        path: path.to_owned(),
    };
    // A slash at its end names a directory (path_resolution(7)), which no
    // key is, though the path's components read the same without it.
    if path.as_os_str().as_encoded_bytes().ends_with(b"/") {
        return Err(unnamed());
    }
    let (Some(directory), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(unnamed());
    };
    let name = name.to_str().ok_or_else(unnamed)?;
    // A bare name is a file of the working directory.
    let directory = if directory.as_os_str().is_empty() {
        Path::new(".")
    } else {
        directory
    };
    let refused = |source| Unopened::Refused {
        path: path.to_owned(),
        source,
    };
    let seed = credential::key::<SEED>(
        Some(directory),
        name,
        Access {
            owner: Some(owner),
            ..KEPT
        },
    )
    .map_err(refused)?;
    Ok(SigningKey::from_seed(&seed)?)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write as _;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;
    use std::path::Path;

    use atomos_secret::credential::Error;
    use atomos_syscall_process::replacement::{Attributes, Existing, replace};

    use super::{Unopened, opened};

    /// The account the tests run as, which owns the files they make: the
    /// owner the command holds the key to.
    fn mine(path: &Path) -> u32 {
        fs::metadata(path).expect("there").uid()
    }

    /// `bytes` written to a file made at `path`, of exactly `mode` whatever
    /// the test's mask: a key file as the owner keeps it.
    fn written(path: &Path, bytes: &[u8], mode: u32) {
        replace(
            path,
            Attributes::mode(mode),
            Existing::Refused,
            |mut file| file.write_all(bytes),
        )
        .expect("written");
    }

    /// The key `bytes` in a file of mode `mode`, opened as the command
    /// opens it: its fingerprint, or why not.
    fn with(bytes: &[u8], mode: u32) -> Result<String, Unopened> {
        let directory = tempfile::tempdir().expect("a directory");
        let source = directory.path().join("release-key");
        written(&source, bytes, mode);
        opened(&source, mine(&source)).map(|key| key.public().fingerprint().to_string())
    }

    /// The cause the one reader of a key gave, where the key was refused.
    fn cause(refused: Result<String, Unopened>) -> Error {
        match refused {
            Err(Unopened::Refused { source, .. }) => source,
            other => panic!("not refused by the reader: {other:?}"),
        }
    }

    /// Verifies: REQ-SIGN-228. Technique: partition. Oracle: RFC 10073
    /// section 3.3 as signature.rs derives a key.
    #[test]
    fn a_seed_of_the_owner_s_alone_opens_the_same_key_every_time() {
        // Specification (D-20261223-0652-2; RFC 10073 section 3.3 as
        // signature.rs derives it): the key is the seed's, the same key for
        // the same seed, whether the file is 0600 or 0400.
        let first = with(&[7; 32], 0o600).expect("opened");
        assert_eq!(with(&[7; 32], 0o400).expect("opened"), first);
        assert_ne!(with(&[8; 32], 0o600).expect("opened"), first);
    }

    /// Verifies: REQ-SIGN-228. Technique: partition, boundary. Oracle: the
    /// owner's rule (D-20261223-0652-2: refused when others can read it),
    /// and the seed's length.
    #[test]
    fn a_key_open_to_its_group_or_others_or_not_a_seed_is_refused_by_its_own_cause() {
        // Partition: each bit of others' alone, and of the group's alone;
        // lengths about 32 (boundary): a byte short, a byte long, none.
        for mode in [0o604, 0o602, 0o601, 0o644] {
            assert!(
                matches!(cause(with(&[7; 32], mode)), Error::Exposed { mode: m, .. } if m == mode),
                "{mode:o}"
            );
        }
        for mode in [0o640, 0o620, 0o610, 0o660] {
            assert!(
                matches!(cause(with(&[7; 32], mode)), Error::Shared { mode: m, allowed: 0, .. } if m == mode),
                "{mode:o}"
            );
        }
        for length in [0_usize, 31, 33, 64] {
            assert!(
                matches!(
                    cause(with(&vec![7; length], 0o600)),
                    Error::Length { length: l, expected: 32, .. } if l == length as u64
                ),
                "{length}"
            );
        }
        let said = atomos_error::said(&with(&[7; 32], 0o644).expect_err("refused"));
        assert!(said.contains("release-key is refused"), "{said}");
        assert!(said.contains("(mode 0644)"), "{said}");
    }

    /// Verifies: REQ-SIGN-228. Technique: partition -- what stands at the
    /// key's name: a link to a seed of 0600, a named pipe, a directory,
    /// nothing. Oracle: open(2), `O_NOFOLLOW` (`ELOOP` at a link), and
    /// fstat(2) of what was opened.
    #[test]
    fn a_key_that_is_a_link_a_pipe_a_directory_or_not_there_is_refused_unfollowed() {
        let directory = tempfile::tempdir().expect("a directory");
        let seed = directory.path().join("seed");
        written(&seed, &[7; 32], 0o600);
        let owner = mine(&seed);
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&seed, &link).expect("linked");
        assert!(matches!(
            opened(&link, owner),
            Err(Unopened::Refused { path, source: Error::Linked { .. } }) if path == link
        ));
        let pipe = directory.path().join("pipe");
        atomos_testkit::told::pipe(&pipe);
        assert!(matches!(
            opened(&pipe, owner),
            Err(Unopened::Refused {
                source: Error::Irregular { .. },
                ..
            })
        ));
        assert!(matches!(
            opened(directory.path(), owner),
            Err(Unopened::Refused {
                source: Error::Irregular { .. },
                ..
            })
        ));
        assert!(matches!(
            opened(&directory.path().join("none"), owner),
            Err(Unopened::Refused {
                source: Error::Absent { .. },
                ..
            })
        ));
        for unnamed in ["/", "release-key/", ".."] {
            assert!(
                matches!(
                    opened(Path::new(unnamed), owner),
                    Err(Unopened::Unnamed { .. })
                ),
                "{unnamed}"
            );
        }
        let untext = std::ffi::OsStr::from_bytes(b"release-\xffkey");
        assert!(matches!(
            opened(&directory.path().join(untext), owner),
            Err(Unopened::Unnamed { .. })
        ));
    }

    /// Verifies: REQ-SIGN-228. Technique: partition -- the file the
    /// owner's account's, another account's; the command run as root.
    /// Oracle: the key's rule (docs/releases.md, "The release key"): the
    /// file is the account's that runs the command, which is never root.
    #[test]
    fn a_key_of_another_account_or_opened_as_root_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let source = directory.path().join("release-key");
        written(&source, &[7; 32], 0o600);
        let owner = mine(&source);
        assert!(opened(&source, owner).is_ok());
        let other = owner.wrapping_add(1);
        assert!(matches!(
            opened(&source, other),
            Err(Unopened::Refused { source: Error::Owned { uid, owner: o, .. }, .. })
                if uid == owner && o == other
        ));
        let root = opened(&source, 0).expect_err("refused");
        assert!(matches!(root, Unopened::Root));
        assert!(
            atomos_error::said(&root).contains("never by root"),
            "{root:?}"
        );
    }
}
