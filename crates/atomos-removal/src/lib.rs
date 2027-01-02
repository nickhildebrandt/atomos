// SPDX-License-Identifier: Apache-2.0

//! A directory taken away whole, and a directory's names sorted out in an
//! order of their own (CONTRIBUTING.md §5d rule 41).
//!
//! `remove_dir_all` removes a directory's entries in the order the file
//! system lists them, and stops at the first one it cannot remove; which
//! it removed by then is the file system's choice, not the program's. A
//! directory a later listing knows by a file in it -- a kept version by its
//! record, a test's run by what it tests, the oracles' tree by its name --
//! would be left under its own name without that file, and passed over as
//! no such thing ever after. So it is taken away whole: renamed first to
//! its name and [`GONE`], a name nothing reads as what it was, the rename
//! synced, and only then removed ([`taken_away`]). What such a removal
//! could not finish is removed again before the next decision, found among
//! a listing by [`sorted_out`].
//!
//! A directory another process takes away at the same moment is as good as
//! taken away: its rename found nothing to rename, or its removal nothing
//! left to remove.
//!
//! ## Why it is a crate of its own
//!
//! The command line takes a kept version and a test's run away so, and
//! `cargo xtask` the oracles' tree; two copies of one rule were one too
//! many, and no crate both may reach holds it (§5d rule 28). It depends on
//! nothing of this project.

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use atomos_syscall_process::replacement::{self, Existing, Name};

/// What a directory being taken away is renamed to, after its own name: a
/// name nothing reads as what the directory was.
pub const GONE: &str = ".gone";

atomos_error::error! {
    /// Why a directory was not taken away.
    #[derive(Debug)]
    pub enum Error {
        /// It could not be renamed out of its name: it is there, as it was.
        #[error("moving {} aside", path.display())]
        Moved {
            /// The directory.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// The directory it is in could not be synced after the rename.
        #[error("syncing {}", path.display())]
        Synced {
            /// The directory it is in.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// What is at the path could not be removed.
        #[error("taking away {}", path.display())]
        Removed {
            /// What could not be removed: a directory out of its name already,
            /// where it was one being taken away.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
    }
}

impl Error {
    /// What it is about: the directory that is still there under its name,
    /// or what is left out of it.
    #[must_use]
    pub fn path(&self) -> &Path {
        match self {
            Self::Moved { path, .. } | Self::Synced { path, .. } | Self::Removed { path, .. } => {
                path
            }
        }
    }
}

/// Where the directory at `at` is while it is taken away: its name and
/// [`GONE`], beside it.
#[must_use]
pub fn aside(at: &Path) -> PathBuf {
    let mut gone = at.as_os_str().to_owned();
    gone.push(GONE);
    PathBuf::from(gone)
}

/// Whether `name` is one a directory is taken away under ([`aside`]).
#[must_use]
pub fn is_aside(name: &OsStr) -> bool {
    name.as_encoded_bytes().ends_with(GONE.as_bytes())
}

/// The directory at `at` taken away whole: what an earlier removal left
/// under its name and [`GONE`] removed first, the directory renamed there,
/// the directory it is in synced, and only then removed. Nothing at `at`,
/// as another process took it away first or takes it away now, is as good.
///
/// # Errors
///
/// [`Error::Removed`] where what was left aside cannot be removed -- the
/// directory is not renamed over it, and stays as it was -- or where the
/// directory, aside now, cannot be; [`Error::Moved`] where it cannot be
/// renamed; [`Error::Synced`] where the directory it is in cannot be
/// synced.
pub fn taken_away(at: &Path) -> Result<(), Error> {
    let gone = aside(at);
    absent(&gone)?;
    // The one move (§5d rule 52), over the name emptied first, as
    // `rename(2)` moves a directory over an empty one.
    let moved = replacement::moved(Name::path(at), Name::path(&gone), Existing::Replaced);
    match moved {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        moved => moved.map_err(|source| Error::Moved {
            path: at.to_owned(),
            source,
        })?,
    }
    let parent = at
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    replacement::directory_synced(Name::path(parent)).map_err(|source| Error::Synced {
        path: parent.to_owned(),
        source,
    })?;
    absent(&gone)
}

/// Nothing at `at` any more: a directory removed with all it holds,
/// anything else -- a link among them -- as itself. Nothing there, or
/// nothing there by the time it is removed, is as good.
///
/// # Errors
///
/// [`Error::Removed`]: what is there cannot be removed.
pub fn absent(at: &Path) -> Result<(), Error> {
    let removed = std::fs::symlink_metadata(at).and_then(|found| {
        if found.is_dir() {
            std::fs::remove_dir_all(at)
        } else {
            std::fs::remove_file(at)
        }
    });
    match removed {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(Error::Removed {
            path: at.to_owned(),
            source: error,
        }),
        _ => Ok(()),
    }
}

/// A directory's names, sorted out: each list in the order of its names,
/// whatever order the file system listed them in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing<T> {
    /// What earlier removals left aside ([`is_aside`]): to be removed
    /// before anything is decided from the rest.
    pub left: Vec<T>,
    /// Every other name.
    pub rest: Vec<T>,
}

/// `names`, a directory's as it listed them, sorted out into what earlier
/// removals left aside and the rest, each in order: the one listing a
/// decision is taken from, the same in any order the names came in.
pub fn sorted_out<T: AsRef<OsStr> + Ord>(names: impl IntoIterator<Item = T>) -> Listing<T> {
    let (mut left, mut rest): (Vec<T>, Vec<T>) =
        names.into_iter().partition(|name| is_aside(name.as_ref()));
    left.sort_unstable();
    rest.sort_unstable();
    Listing { left, rest }
}

#[cfg(test)]
mod tests {
    //! A directory taken away whole, whatever stops its removal and
    //! whoever else takes it away; and a listing sorted out the same in
    //! every order.

    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use proptest::prelude::{Just, Strategy as _, prop_assert_eq, proptest};

    use super::{Error, Listing, absent, aside, is_aside, sorted_out, taken_away};

    /// The names in the directory at `at`, in order.
    fn listed(at: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(at)
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .into_string()
                    .expect("UTF-8")
            })
            .collect();
        names.sort();
        names
    }

    /// The mode of what is at `at` set to `mode`.
    fn set(at: &Path, mode: u32) {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: a file or directory of this test's tree, given its mode"
        )]
        std::fs::set_permissions(at, std::fs::Permissions::from_mode(mode)).expect("set");
    }

    /// A directory at `at` holding a file and a directory nothing may be
    /// removed from: a removal of it stops part of the way.
    fn held(at: &Path) {
        std::fs::create_dir_all(at.join("locked")).expect("made");
        std::fs::write(at.join("record.json"), "{}").expect("written");
        std::fs::write(at.join("locked/held"), "").expect("written");
        set(&at.join("locked"), 0o500);
    }

    #[test]
    fn a_directory_is_taken_away_whole_what_an_earlier_removal_left_first() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path().join("20240601t0000z");
        std::fs::create_dir_all(at.join("inner")).expect("made");
        std::fs::write(at.join("record.json"), "{}").expect("written");
        // What an earlier removal left -- a file, here -- goes first.
        std::fs::write(aside(&at), "left").expect("written");
        taken_away(&at).expect("taken away");
        assert_eq!(listed(directory.path()), Vec::<String>::new());
        // Nothing there is as good: taken away already.
        taken_away(&at).expect("nothing to take away");
        absent(&at).expect("nothing there");
    }

    #[test]
    fn a_removal_that_stops_part_of_the_way_leaves_the_directory_out_of_its_name() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path().join("20240601t0000z");
        let gone = aside(&at);
        held(&at);
        let Err(Error::Removed { path, .. }) = taken_away(&at) else {
            panic!("refused");
        };
        assert_eq!(path, gone);
        assert_eq!(listed(directory.path()), ["20240601t0000z.gone"]);
        // Made again under its name while what was left cannot go either:
        // said, and never renamed over it -- it stays as it is.
        std::fs::create_dir(&at).expect("made");
        let refused = taken_away(&at).expect_err("still held");
        assert_eq!(refused.path(), gone);
        assert!(
            atomos_error::said(&refused).starts_with(&format!("taking away {}: ", gone.display())),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(
            listed(directory.path()),
            ["20240601t0000z", "20240601t0000z.gone"]
        );
        // Once it can go, both go.
        set(&gone.join("locked"), 0o700);
        taken_away(&at).expect("taken away");
        assert_eq!(listed(directory.path()), Vec::<String>::new());
    }

    #[test]
    fn a_directory_that_cannot_be_renamed_is_said_and_stays_as_it_was() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path().join("4242");
        std::fs::create_dir(&at).expect("made");
        set(directory.path(), 0o500);
        let refused = taken_away(&at);
        set(directory.path(), 0o700);
        let Err(Error::Moved { path, .. }) = &refused else {
            panic!("refused: {refused:?}");
        };
        assert_eq!(path, &at);
        assert_eq!(refused.expect_err("refused").path(), at);
        assert_eq!(listed(directory.path()), ["4242"]);
    }

    #[test]
    fn a_rename_that_cannot_be_synced_is_said_by_the_directory_it_is_in() {
        // A directory that may be written and passed through, and not read:
        // the rename is made, and the directory cannot be opened to sync it.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path().join("4242");
        std::fs::create_dir(&at).expect("made");
        set(directory.path(), 0o300);
        let refused = taken_away(&at);
        set(directory.path(), 0o700);
        let Err(Error::Synced { path, .. }) = &refused else {
            panic!("refused: {refused:?}");
        };
        assert_eq!(path, directory.path());
        assert_eq!(listed(directory.path()), ["4242.gone"]);
    }

    #[test]
    fn a_directory_another_takes_away_at_the_same_moment_is_as_good_as_taken_away() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path().join("20240601t0000z");
        // Renamed aside by another already, and half removed: what is left
        // goes, and there is nothing to rename.
        std::fs::create_dir_all(aside(&at).join("inner")).expect("made");
        taken_away(&at).expect("taken away by another");
        assert_eq!(listed(directory.path()), Vec::<String>::new());
        // Two at once, again and again: each is done, neither fails, and
        // nothing is left.
        for _ in 0..64 {
            for inner in ["a", "b", "c/d", "e/f/g"] {
                std::fs::create_dir_all(at.join(inner)).expect("made");
                std::fs::write(at.join(inner).join("file"), "").expect("written");
            }
            let barrier = std::sync::Barrier::new(2);
            std::thread::scope(|scope| {
                let both = [(); 2].map(|()| {
                    scope.spawn(|| {
                        barrier.wait();
                        taken_away(&at)
                    })
                });
                for one in both {
                    one.join().expect("ran").expect("taken away");
                }
            });
            assert_eq!(listed(directory.path()), Vec::<String>::new());
        }
    }

    #[test]
    fn what_is_absent_is_a_directory_with_all_it_holds_a_file_or_a_link_as_itself() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let kept = directory.path().join("kept");
        std::fs::create_dir(&kept).expect("made");
        std::fs::write(kept.join("file"), "").expect("written");
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&kept, &link).expect("linked");
        absent(&link).expect("the link goes");
        assert_eq!(listed(&kept), ["file"]);
        absent(&kept.join("file")).expect("the file goes");
        absent(&kept).expect("the directory goes");
        assert_eq!(listed(directory.path()), Vec::<String>::new());
        // What cannot go is said by its path.
        held(&kept);
        let refused = absent(&kept).expect_err("held");
        set(&kept.join("locked"), 0o700);
        assert_eq!(refused.path(), kept);
    }

    #[test]
    fn a_name_is_one_taken_away_under_where_it_ends_so() {
        assert!(is_aside("20240601t0000z.gone".as_ref()));
        assert!(is_aside(".gone".as_ref()));
        assert!(!is_aside("20240601t0000z".as_ref()));
        assert!(!is_aside("gone".as_ref()));
        assert_eq!(
            aside(Path::new("a/4242")),
            Path::new("a/4242.gone").to_path_buf()
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_listing_is_sorted_out_the_same_in_every_order(
            (names, listed) in proptest::collection::btree_set("[a-z0-9]{1,6}(\\.gone)?", 0..12)
                .prop_flat_map(|names| {
                    let names: Vec<String> = names.into_iter().collect();
                    (Just(names.clone()), Just(names).prop_shuffle())
                })
        ) {
            let sorted = sorted_out(listed);
            let (left, rest): (Vec<String>, Vec<String>) =
                names.into_iter().partition(|name| name.as_bytes().ends_with(b".gone"));
            prop_assert_eq!(sorted, Listing { left, rest });
        }
    }
}
