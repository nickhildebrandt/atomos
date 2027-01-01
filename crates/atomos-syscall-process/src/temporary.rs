// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A directory of a program's own for as long as it needs one: made under
//! a name no other has, its owner's alone, and removed with everything in
//! it when it is dropped -- the one temporary directory of atomos's
//! programs; a test's is a `tempfile::TempDir` (CONTRIBUTING §5d rule 31).

use std::ffi::{CString, OsStr, OsString};
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use crate::Errno;
use crate::file::{At, mkdirat};

/// A directory made for a while, removed when it is dropped unless it is
/// [kept](Self::keep).
#[derive(Debug)]
pub struct TemporaryDirectory {
    /// Where it is; none once it is kept.
    path: Option<PathBuf>,
}

impl TemporaryDirectory {
    /// A new directory in `parent`, named `prefix` and 16 random
    /// hexadecimal digits, mode `0700`.
    ///
    /// # Errors
    ///
    /// What the kernel answered: `parent` is not there or not writable,
    /// or -- by a writer that knew the name in advance, which none can --
    /// the name is taken.
    pub fn new_in(parent: &Path, prefix: &str) -> Result<Self, io::Error> {
        let path = parent.join(random_name(prefix)?);
        let named = CString::new(path.as_os_str().as_bytes())?;
        mkdirat(At::WorkingDirectory, &named, 0o700)?;
        Ok(Self { path: Some(path) })
    }

    /// Where it is.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.path.as_deref().unwrap_or(Path::new(""))
    }

    /// Where it is, no longer removed: its owner removes it.
    #[must_use]
    pub fn keep(mut self) -> PathBuf {
        self.path.take().unwrap_or_default()
    }

    /// The system's temporary directory, `TMPDIR` or `/tmp`: the one way
    /// to it, which the QEMU tests' workspace takes where `/var/tmp` is
    /// not there (the owner table's row of `system_place`).
    #[must_use]
    pub fn system_place() -> PathBuf {
        system_temporary_directory()
    }
}

/// The system's temporary directory, `TMPDIR` or `/tmp`.
#[expect(
    clippy::disallowed_methods,
    reason = "the temporary module's one way to the system's temporary directory (§5d rule 31)"
)]
fn system_temporary_directory() -> PathBuf {
    std::env::temp_dir()
}

impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            // Nothing to say it to: what could not be removed stays, as a
            // crash would leave it, for its owner's next start to find.
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

/// `prefix` and 64 bits of the kernel's randomness, in 16 lowercase
/// hexadecimal digits: a name no other writer meets on, which a sweep
/// knows by its form -- a temporary directory's, a replacement's own, a
/// hidden name a program makes beside what it moves into place.
///
/// # Errors
///
/// What the kernel's randomness answered.
pub fn random_name(prefix: &str) -> Result<OsString, Errno> {
    let mut random = [0_u8; 8];
    crate::random::fill(&mut random)?;
    let number = u64::from_be_bytes(random);
    Ok(OsString::from(format!("{prefix}{number:016x}")))
}

/// Whether `name` is of the form [`random_name`] gives with `prefix`:
/// `prefix` and exactly 16 lowercase hexadecimal digits -- what a sweep of
/// a writer's own names may take away, and no name of anyone else's that
/// merely begins alike.
#[must_use]
pub fn is_random_name(name: &OsStr, prefix: &str) -> bool {
    name.to_str()
        .and_then(|name| name.strip_prefix(prefix))
        .is_some_and(|digits| {
            digits.len() == 16
                && digits
                    .bytes()
                    .all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f'))
        })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::PermissionsExt as _;

    use super::{TemporaryDirectory, is_random_name, random_name};

    /// A directory of the test's own.
    fn scratch() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-temporary-")
            .tempdir()
            .expect("a directory")
    }

    /// Verifies: REQ-FILE-5. Technique: state transition -- made, filled,
    /// dropped. Oracle: specification -- its owner's alone, named by its
    /// prefix and 16 hexadecimal digits, and gone with what it held.
    #[test]
    fn a_temporary_directory_is_its_owner_s_and_goes_with_what_it_holds() {
        let parent = scratch();
        let made = TemporaryDirectory::new_in(parent.path(), "member-").expect("made");
        let path = made.path().to_owned();
        let name = path
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        let digits = name.strip_prefix("member-").expect("its prefix");
        assert_eq!(digits.len(), 16);
        assert!(digits.chars().all(|digit| digit.is_ascii_hexdigit()));
        let permissions = fs::metadata(&path).expect("there").permissions().mode();
        assert_eq!(permissions & 0o7777, 0o700);
        fs::create_dir(path.join("inner")).expect("made");
        fs::write(path.join("inner/file"), b"held").expect("written");
        let other = TemporaryDirectory::new_in(parent.path(), "member-").expect("made");
        assert_ne!(other.path(), path, "two are never one");
        drop(made);
        assert!(!path.exists());
        assert!(other.path().is_dir());
    }

    /// Verifies: REQ-FILE-5. Technique: equivalence partitioning and
    /// boundary values -- a name `random_name` made; one digit fewer and
    /// one more; an uppercase digit and a letter past `f`; another prefix;
    /// a name that is no UTF-8. Oracle: specification -- a sweep knows a
    /// writer's own name by its form, exactly, and no other.
    #[test]
    fn a_random_name_is_known_by_its_exact_form_alone() {
        let made = random_name(".replacing-").expect("a name");
        assert!(is_random_name(&made, ".replacing-"));
        for (name, taken) in [
            (".replacing-0123456789abcdef", true),
            (".replacing-0123456789abcde", false),
            (".replacing-0123456789abcdef0", false),
            (".replacing-0123456789ABCDEF", false),
            (".replacing-0123456789abcdeg", false),
            (".moving-0123456789abcdef", false),
            (".replacing-l", false),
        ] {
            assert_eq!(
                is_random_name(std::ffi::OsStr::new(name), ".replacing-"),
                taken,
                "{name}"
            );
        }
        assert!(!is_random_name(
            std::ffi::OsStr::from_bytes(b".replacing-0123456789abcd\xff\xff"),
            ".replacing-"
        ));
    }

    /// Technique: equivalence partitioning -- the one place there is.
    /// Oracle: specification -- `std::env::temp_dir`'s, an absolute path,
    /// and a directory on every machine a test runs on.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the temporary module's own test of its way to the system's temporary directory \
                  (§5d rule 31)"
    )]
    fn the_system_place_is_the_system_s_temporary_directory() {
        let place = TemporaryDirectory::system_place();
        assert!(place.is_absolute(), "{}", place.display());
        assert!(place.is_dir(), "{}", place.display());
    }

    /// Verifies: REQ-FILE-5. Technique: state transition -- kept, then
    /// dropped. Oracle: specification -- a kept directory stays.
    #[test]
    fn a_kept_directory_stays() {
        let parent = scratch();
        let made = TemporaryDirectory::new_in(parent.path(), "kept-").expect("made");
        let path = made.keep();
        assert!(path.is_dir());
        fs::remove_dir(&path).expect("its owner removes it");
    }

    /// Verifies: REQ-FILE-5. Technique: equivalence partitioning -- a
    /// parent that is not there. Oracle: specification -- the kernel's
    /// answer.
    #[test]
    fn a_parent_that_is_not_there_is_answered() {
        let parent = scratch();
        let error =
            TemporaryDirectory::new_in(&parent.path().join("absent"), "x-").expect_err("no parent");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }
}
