// SPDX-License-Identifier: Apache-2.0

//! A tree of directories and files a test copies whole: a fixture of the
//! repository -- an example project, the kernel's files of a machine --
//! laid where the test may change it, the fixture itself kept as it is.
//! Written once for every crate's tests (CONTRIBUTING.md §5d rule 30).
//!
//! A fixture is directories and files alone: the repository holds no link
//! ([`copied`] refuses one), and a test that needs links lays them itself
//! after the copy, as the kernel's captured machines do from their
//! `links.tsv`.

use std::path::Path;

/// Every directory and file beneath `from` copied to the same place
/// beneath `to`: `to` made where it is not, then each directory made and
/// each file copied, its bytes and its mode.
///
/// # Panics
///
/// Where a directory cannot be listed or made or a file cannot be copied,
/// and at anything beneath `from` that is neither a directory nor a file
/// -- a link, a socket --, naming it: a fixture is directories and files,
/// and a link would reach beyond it.
pub fn copied(from: &Path, to: &Path) {
    let failed = |what: &str, path: &Path, error: &std::io::Error| -> ! {
        panic!("{what} {}: {}", path.display(), atomos_error::said(error))
    };
    std::fs::create_dir_all(to)
        .unwrap_or_else(|error| failed("could not make the directory", to, &error));
    let entries = std::fs::read_dir(from)
        .and_then(|entries| {
            entries
                .map(|entry| entry.and_then(|entry| Ok((entry.file_name(), entry.file_type()?))))
                .collect::<Result<Vec<_>, _>>()
        })
        .unwrap_or_else(|error| failed("could not list the directory", from, &error));
    for (name, kind) in entries {
        let (path, into) = (from.join(&name), to.join(&name));
        if kind.is_dir() {
            copied(&path, &into);
        } else if kind.is_file() {
            std::fs::copy(&path, &into)
                .unwrap_or_else(|error| failed("could not copy the file", &path, &error));
        } else {
            panic!(
                "{} is neither a directory nor a file, and a fixture holds those alone",
                path.display()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use super::copied;

    /// Every directory and file beneath `root`, each with its bytes -- none
    /// for a directory -- by its path from `root`, in order.
    fn listed(root: &Path) -> Vec<(String, Option<Vec<u8>>)> {
        let mut found = Vec::new();
        let mut open = vec![root.to_path_buf()];
        while let Some(directory) = open.pop() {
            for entry in std::fs::read_dir(&directory).expect("listed") {
                let path = entry.expect("an entry").path();
                let name = path
                    .strip_prefix(root)
                    .expect("beneath the root")
                    .display()
                    .to_string();
                if path.is_dir() {
                    found.push((name, None));
                    open.push(path);
                } else {
                    found.push((name, Some(std::fs::read(&path).expect("read"))));
                }
            }
        }
        found.sort();
        found
    }

    /// Verifies: CONTRIBUTING.md §5d rule 30. Technique: partition -- a
    /// file at the top, a directory with a file, an empty directory, a
    /// directory within a directory, a file of a mode no usual umask (002,
    /// 022, 027, 077) gives a file made (0o604: its owner's to write, its
    /// group's not even to read), and a copy into a directory not made yet
    /// and into one made already. Oracle: the tree read back, each path,
    /// its bytes and its mode as the original's; and a file written beside
    /// the copy not of that mode, which an unusual umask (062) gives, so
    /// that a copy that lost the mode could not pass.
    #[test]
    fn every_directory_and_file_is_copied_to_its_place_beneath_the_copy() {
        let from = tempfile::tempdir().expect("a fixture");
        std::fs::write(from.path().join("atomos.project.yaml"), "name: office\n").expect("a file");
        std::fs::create_dir_all(from.path().join("machines/gw")).expect("directories");
        std::fs::write(from.path().join("machines/gw.yaml"), "name: gw\n").expect("a file");
        std::fs::write(from.path().join("machines/gw/notes"), [0_u8, 255]).expect("a file");
        std::fs::create_dir(from.path().join("empty")).expect("an empty directory");
        let uncommon = from.path().join("machines/key");
        std::fs::write(&uncommon, "the key's bytes").expect("a file");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the fixture's file, given a mode no usual umask gives"
        )]
        std::fs::set_permissions(&uncommon, std::fs::Permissions::from_mode(0o604))
            .expect("a mode no usual umask gives");
        let mode_of =
            |path: &Path| std::fs::metadata(path).expect("there").permissions().mode() & 0o777;

        let (new, made) = (
            tempfile::tempdir().expect("a directory"),
            tempfile::tempdir().expect("the copy's directory"),
        );
        for to in [new.path().join("new/copy"), made.path().to_path_buf()] {
            copied(from.path(), &to);
            assert_eq!(listed(&to), listed(from.path()));
            assert_eq!(mode_of(&to.join("machines/key")), 0o604);
        }
        let written = new.path().join("written");
        std::fs::write(&written, "the key's bytes").expect("a file written");
        assert_ne!(mode_of(&written), 0o604, "a file written has the mode");
        assert_eq!(listed(from.path()).len(), 7, "the fixture is as it was");
    }

    /// Verifies: CONTRIBUTING.md §5d rule 30. Technique: fault-injection, a
    /// link in the fixture. Oracle: specification -- a fixture is
    /// directories and files.
    #[test]
    #[should_panic(expected = "is neither a directory nor a file")]
    fn a_link_in_the_fixture_fails_the_test() {
        let from = tempfile::tempdir().expect("a fixture");
        std::os::unix::fs::symlink("/etc/os-release", from.path().join("link")).expect("a link");
        let into = tempfile::tempdir().expect("the copy's directory");
        copied(from.path(), into.path());
    }

    /// Verifies: CONTRIBUTING.md §5d rule 30. Technique: fault-injection, a
    /// fixture that is not there. Oracle: specification -- the test fails,
    /// naming it.
    #[test]
    #[should_panic(expected = "could not list the directory /nonexistent-atomos/fixture")]
    fn a_fixture_that_is_not_there_fails_the_test() {
        let into = tempfile::tempdir().expect("the copy's directory");
        copied(Path::new("/nonexistent-atomos/fixture"), into.path());
    }

    /// Verifies: CONTRIBUTING.md §5d rule 30. Technique: fault-injection, a
    /// copy beneath a file. Oracle: specification -- the test fails, naming
    /// the directory it could not make.
    #[test]
    #[should_panic(expected = "could not make the directory")]
    fn a_copy_that_cannot_be_made_fails_the_test() {
        let from = tempfile::tempdir().expect("a fixture");
        let into = tempfile::tempdir().expect("the copy's directory");
        std::fs::write(into.path().join("file"), "").expect("a file");
        copied(from.path(), &into.path().join("file/copy"));
    }

    /// Verifies: CONTRIBUTING.md §5d rule 30. Technique: fault-injection, a
    /// directory where the copy of a file goes. Oracle: specification --
    /// the test fails, naming the file it could not copy.
    #[test]
    #[should_panic(expected = "could not copy the file")]
    fn a_file_that_cannot_be_copied_fails_the_test() {
        let from = tempfile::tempdir().expect("a fixture");
        std::fs::write(from.path().join("atomos.project.yaml"), "name: office\n").expect("a file");
        let into = tempfile::tempdir().expect("the copy's directory");
        std::fs::create_dir(into.path().join("atomos.project.yaml")).expect("in the file's place");
        copied(from.path(), into.path());
    }
}
