// SPDX-License-Identifier: Apache-2.0

//! A program's set on the disk: the lists it reads, each as its publisher
//! published it (`<word>.txt`) with what the fetcher knows of it
//! (`<word>.kept`, [`crate::kept::Kept`]'s lines), and what its kind's
//! steps compiled them to -- one directory, [`SET`], in the program's
//! directory, which its unit reads.
//!
//! A new set is made whole beside it, [`STAGED`], and takes its place in
//! one step: where a set is there, the two directories' names are
//! exchanged (`RENAME_EXCHANGE`), so that the name never holds nothing and
//! never half of either; where none is there yet, the staged one is given
//! the name. A reader that opened the set before the swap reads the set it
//! opened to its end: the set swapped out is taken away only when the next
//! is staged. A set never staged whole -- a run that ended, a gate that was
//! red -- is taken away, and the set before stays.
//!
//! Every file and directory is readable by everyone: what a list holds is
//! public, and the program that reads the set runs as another account.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use atomos_syscall_process::replacement::{Existing, Name, exchanged, moved};

/// The set a program reads, in its directory.
pub const SET: &str = "set";

/// The set being made, beside it: taken away before each is made anew.
pub const STAGED: &str = "staged";

/// The most bytes one `copy_file_range(2)` of a carried file is asked
/// for: a gibibyte, within what the kernel copies in one call.
const COPIED: usize = 1 << 30;

/// The file of a set that names each of its lists' licences, as a person
/// reads them beside the texts.
pub const LICENCES: &str = "licences.txt";

/// The set of the program whose directory is `directory`.
#[must_use]
pub fn of(directory: &Path) -> PathBuf {
    directory.join(SET)
}

/// The text of the list `word` in `set`, as published.
#[must_use]
pub fn list_file(set: &Path, word: &str) -> PathBuf {
    set.join(format!("{word}.txt"))
}

/// What is known of the list `word` in `set`.
#[must_use]
pub fn kept_file(set: &Path, word: &str) -> PathBuf {
    set.join(format!("{word}.kept"))
}

atomos_error::error! {
    /// Why a file's name is none a set may hold.
    #[error(
        "{name:?} is no name of a set's file: one to 64 lower-case letters, digits, `-` and `.`, \
         not starting with `.`"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unnamed {
        /// The name.
        pub name: String,
    }
}

/// Whether `name` may name a file of a set: a single component, never one
/// that reaches outside the set or hides in it.
fn named(name: &str) -> Result<(), Unnamed> {
    let lawful = (1..=64).contains(&name.len())
        && !name.starts_with('.')
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-.".contains(&byte)
        });
    if lawful {
        Ok(())
    } else {
        Err(Unnamed {
            name: name.to_owned(),
        })
    }
}

/// A set being made beside the program's set: written file by file, then
/// [`Staged::swapped`] into its place. Dropped without the swap, it is
/// taken away and the set before stays.
#[derive(Debug)]
pub struct Staged {
    /// The program's directory.
    directory: PathBuf,
    /// The staged set, in it.
    path: PathBuf,
    /// Whether it took the set's place.
    swapped: bool,
}

impl Staged {
    /// A new, empty set staged in `directory`, the program's: what a set
    /// staged before left there taken away first.
    ///
    /// # Errors
    ///
    /// What the system says.
    pub fn beside(directory: &Path) -> Result<Self, std::io::Error> {
        let path = directory.join(STAGED);
        removed(&path)?;
        fs::DirBuilder::new().mode(0o755).create(&path)?;
        Ok(Self {
            directory: directory.to_owned(),
            path,
            swapped: false,
        })
    }

    /// `bytes` written as its file `name`, readable by everyone and on the
    /// disk before this returns.
    ///
    /// # Errors
    ///
    /// [`Unnamed`] as an `InvalidInput` where `name` names no file of a set;
    /// what the system says otherwise.
    pub fn write(&self, name: &str, bytes: &[u8]) -> Result<(), std::io::Error> {
        named(name)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(self.path.join(name))?;
        file.write_all(bytes)?;
        file.sync_all()
    }

    /// The files of `set`, the set read, whose names begin with `prefix`,
    /// copied into the staged set as they are, within the kernel
    /// ([`atomos_syscall::fs::copy_whole`]'s `copy_file_range(2)`, which
    /// shares their blocks where the file system can), each readable by
    /// everyone and on the disk before this returns, as a file written is.
    ///
    /// # Errors
    ///
    /// What the system says.
    pub fn carried(&self, set: &Path, prefix: &str) -> Result<(), std::io::Error> {
        for entry in fs::read_dir(set)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(name) = name.to_str().filter(|name| name.starts_with(prefix)) {
                let from = fs::File::open(entry.path())?;
                let into = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o644)
                    .open(self.path.join(name))?;
                atomos_syscall::fs::copy_whole(&from, (&into, 0), COPIED, |_| true)
                    .map_err(std::io::Error::other)?;
                into.sync_all()?;
            }
        }
        Ok(())
    }

    /// The staged set in the place of the set, in one step, and on the
    /// disk: the set before, where there was one, at the staged name until
    /// the next set is staged.
    ///
    /// # Errors
    ///
    /// What the system says: the set before stays where the names could
    /// not be exchanged or given.
    pub fn swapped(mut self) -> Result<(), std::io::Error> {
        synced(&self.path)?;
        let set = of(&self.directory);
        // The first set has no set before to exchange with: it is given
        // the name, which nothing holds.
        match exchanged(Name::path(&self.path), Name::path(&set)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                moved(Name::path(&self.path), Name::path(&set), Existing::Refused)
            }
            other => other,
        }?;
        self.swapped = true;
        synced(&self.directory)
    }
}

impl Drop for Staged {
    /// A set never swapped is taken away: what is staged and not swapped is
    /// nothing a program reads.
    fn drop(&mut self) {
        if !self.swapped {
            let _ = removed(&self.path);
        }
    }
}

/// The directory at `path` taken away with what it holds, where it is
/// there.
fn removed(path: &Path) -> Result<(), std::io::Error> {
    match fs::remove_dir_all(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// The directory at `path` on the disk, with the names in it.
fn synced(path: &Path) -> Result<(), std::io::Error> {
    fs::File::open(path)?.sync_all()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use proptest::prelude::*;

    use super::{SET, STAGED, Staged, Unnamed, kept_file, list_file, named, of};

    fn files(set: &std::path::Path) -> Vec<(String, String)> {
        let mut files: Vec<(String, String)> = std::fs::read_dir(set)
            .expect("a set")
            .map(|entry| {
                let entry = entry.expect("an entry");
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    std::fs::read_to_string(entry.path()).expect("a text"),
                )
            })
            .collect();
        files.sort();
        files
    }

    /// Verifies: REQ-PROGDATA-4. Technique: state-transition. Oracle: specification.
    /// The first set is given the name, and each next takes its place whole: a
    /// reader that opened the set before reads the set it opened. Inputs: state
    /// transitions (none, one, the next). Judged by: the module's statement of
    /// a swap.
    #[test]
    fn a_set_takes_the_place_of_the_one_before_whole() {
        let directory = tempfile::tempdir().expect("a directory");
        let staged = Staged::beside(directory.path()).expect("staged");
        staged.write("easylist.txt", b"one\n").expect("written");
        staged.write("easylist.kept", b"kept\n").expect("written");
        assert_eq!(
            std::fs::read(directory.path().join(STAGED).join("easylist.txt")).expect("read"),
            b"one\n"
        );
        staged.swapped().expect("swapped");
        let set = of(directory.path());
        assert_eq!(set, directory.path().join(SET));
        assert_eq!(
            files(&set),
            [
                ("easylist.kept".to_owned(), "kept\n".to_owned()),
                ("easylist.txt".to_owned(), "one\n".to_owned())
            ]
        );
        let opened = std::fs::File::open(&set).expect("opened");
        let staged = Staged::beside(directory.path()).expect("staged");
        staged.write("easylist.txt", b"two\n").expect("written");
        staged.swapped().expect("swapped");
        assert_eq!(
            files(&set),
            [("easylist.txt".to_owned(), "two\n".to_owned())]
        );
        // The set the reader opened is the one before, whole, until the
        // next is staged.
        let before = directory.path().join(STAGED);
        assert_eq!(
            std::fs::read_to_string(before.join("easylist.txt")).expect("the set before"),
            "one\n"
        );
        drop(opened);
        let staged = Staged::beside(directory.path()).expect("staged");
        assert!(!before.join("easylist.txt").exists());
        drop(staged);
        assert!(!before.exists());
        // Readable by everyone.
        let mode = std::fs::metadata(list_file(&set, "easylist"))
            .expect("a file")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644);
        assert_eq!(
            std::fs::metadata(&set).expect("a set").permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(kept_file(&set, "easylist"), set.join("easylist.kept"));
    }

    /// Verifies: REQ-PROGDATA-5. Technique: partition. Oracle: specification.
    /// The files of a kind are carried from the set read into the next set as
    /// they are, and no other; a set that is not there carries nothing. Inputs:
    /// a file of the kind, one of another, and no set. Judged by: the files and
    /// their contents in the next set.
    #[test]
    fn a_kind_s_files_are_carried_as_they_are() {
        let directory = tempfile::tempdir().expect("a directory");
        let staged = Staged::beside(directory.path()).expect("staged");
        staged.write("filter.engine", b"engine\n").expect("written");
        staged.write("sites.set", b"sites\n").expect("written");
        staged.swapped().expect("swapped");
        let set = of(directory.path());
        let staged = Staged::beside(directory.path()).expect("staged");
        staged.carried(&set, "filter.").expect("carried");
        staged.swapped().expect("swapped");
        assert_eq!(
            files(&set),
            [("filter.engine".to_owned(), "engine\n".to_owned())]
        );
        let staged = Staged::beside(directory.path()).expect("staged");
        let error = staged
            .carried(&directory.path().join("absent"), "filter.")
            .expect_err("refused");
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    }

    /// Verifies: REQ-PROGDATA-4. Technique: fault-injection. Oracle: specification.
    /// A set staged and never swapped -- a red gate, a run that ended -- is
    /// taken away, and the set before is the one read. Inputs: fault injection
    /// (the swap left out). Judged by: the set's files before and after.
    #[test]
    fn a_set_never_swapped_leaves_the_set_before() {
        let directory = tempfile::tempdir().expect("a directory");
        let staged = Staged::beside(directory.path()).expect("staged");
        staged.write("a.txt", b"good\n").expect("written");
        staged.swapped().expect("swapped");
        let staged = Staged::beside(directory.path()).expect("staged");
        staged.write("a.txt", b"red\n").expect("written");
        drop(staged);
        assert_eq!(
            files(&of(directory.path())),
            [("a.txt".to_owned(), "good\n".to_owned())]
        );
        assert!(!directory.path().join(STAGED).exists());
    }

    /// Verifies: REQ-PROGDATA-4. Technique: partition. Oracle: specification.
    /// A name is one component of a set's own: nothing that climbs out, hides,
    /// or is written twice. Inputs: equivalence classes. Judged by: the rule
    /// [`Unnamed`] states.
    #[test]
    fn a_set_s_file_is_named_within_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let staged = Staged::beside(directory.path()).expect("staged");
        for name in ["", "../a", "a/b", ".hidden", "Upper", &"a".repeat(65)] {
            let error = staged.write(name, b"").expect_err("refused");
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{name:?}");
            assert_eq!(
                named(name),
                Err(Unnamed {
                    name: name.to_owned()
                })
            );
        }
        staged.write("a-1.engine", b"").expect("written");
        let twice = staged.write("a-1.engine", b"").expect_err("refused");
        assert_eq!(twice.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(
            Unnamed {
                name: "x".to_owned()
            }
            .to_string()
            .contains("one to 64")
        );
    }

    /// Verifies: REQ-PROGDATA-4. Technique: fault-injection. Oracle: specification.
    /// A program's directory that cannot be written stages nothing, or swaps
    /// nothing, and says the system's word for it. Inputs: fault injection.
    /// Judged by: the error the system gives.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn a_directory_that_cannot_be_written_stages_or_swaps_nothing() {
        let missing = tempfile::tempdir().expect("a directory");
        let gone = missing.path().join("absent");
        let error = Staged::beside(&gone).expect_err("refused");
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        // A directory whose names cannot be exchanged keeps the set before.
        let directory = tempfile::tempdir().expect("a directory");
        let staged = Staged::beside(directory.path()).expect("staged");
        staged.write("a.txt", b"good\n").expect("written");
        staged.swapped().expect("swapped");
        let staged = Staged::beside(directory.path()).expect("staged");
        staged.write("a.txt", b"red\n").expect("written");
        let mode = |mode| {
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(mode))
                .expect("a mode");
        };
        mode(0o555);
        let error = staged.swapped().expect_err("refused");
        mode(0o755);
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            files(&of(directory.path())),
            [("a.txt".to_owned(), "good\n".to_owned())]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-PROGDATA-4. Technique: property. Oracle: invariant.
        /// Whatever sets are staged and swapped in turn, the set read is always
        /// the last one swapped, whole, and nothing staged and dropped is ever
        /// read. Inputs: random sequences of operations. Judged by: a model --
        /// the last swapped contents.
        #[test]
        fn the_set_read_is_always_the_last_swapped_whole(
            steps in proptest::collection::vec((any::<bool>(), 0_u8..4, "[a-z]{0,12}"), 1..12)
        ) {
            let directory = tempfile::tempdir().expect("a directory");
            let mut model: Option<Vec<(String, String)>> = None;
            for (swap, count, text) in steps {
                let staged = Staged::beside(directory.path()).expect("staged");
                let mut written = Vec::new();
                for index in 0..count {
                    let name = format!("l{index}.txt");
                    staged.write(&name, text.as_bytes()).expect("written");
                    written.push((name, text.clone()));
                }
                if swap {
                    staged.swapped().expect("swapped");
                    model = Some(written);
                } else {
                    drop(staged);
                }
                let set = of(directory.path());
                match &model {
                    Some(model) => prop_assert_eq!(&files(&set), model),
                    None => prop_assert!(!set.exists()),
                }
            }
        }
    }
}
