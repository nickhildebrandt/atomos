// SPDX-License-Identifier: Apache-2.0

//! A second name a test gives a file: a program run under another name --
//! a program of many that looks at the name it was started by -- or a hard
//! link laid as data, in a tree an archive, a layer or a cache is made of.
//!
//! The program writes no file under a second name: a name gets its content
//! by the one replacement (CONTRIBUTING.md §5d rule 52), which links by its
//! own calls, and `std::fs::hard_link` is refused everywhere else by the
//! owner table (`ci/owners.tsv`), the places that lay hard links as data
//! named there. A test's fixture is made here, the one place of the test
//! kit's that links, so that no test file lifts that refusal itself.

use std::path::Path;

/// `link` made a second name of the file at `original`: `link(2)`, the same
/// file under both, refused where `link` is taken.
///
/// # Errors
///
/// What the kernel answered: `original` missing, `link` taken, or the two
/// on different file systems.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's fixture: a file under a second name, the one place of the test kit's that \
              links (§5d rule 52)"
)]
pub fn hard(original: impl AsRef<Path>, link: impl AsRef<Path>) -> Result<(), std::io::Error> {
    std::fs::hard_link(original, link)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt as _;

    use super::hard;

    /// Verifies: REQ-FILE-6. Technique: equivalence partitioning -- a free
    /// name, a taken one, a missing original. Oracle: specification -- one
    /// file under both names, by its inode and its count of links; a taken
    /// name left as it was.
    #[test]
    fn a_second_name_is_the_same_file_and_a_taken_one_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let (original, link) = (directory.path().join("a"), directory.path().join("b"));
        std::fs::write(&original, b"once").expect("written");
        hard(&original, &link).expect("linked");
        let (first, second) = (
            std::fs::metadata(&original).expect("there"),
            std::fs::metadata(&link).expect("there"),
        );
        assert_eq!((first.ino(), first.nlink()), (second.ino(), 2));
        std::fs::write(directory.path().join("c"), b"other").expect("written");
        let taken = hard(&original, directory.path().join("c")).expect_err("taken");
        assert_eq!(taken.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(
            std::fs::read(directory.path().join("c")).expect("read"),
            b"other"
        );
        let missing =
            hard(directory.path().join("none"), directory.path().join("d")).expect_err("missing");
        assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);
    }
}
