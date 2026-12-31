// SPDX-License-Identifier: Apache-2.0

//! A directory of atomos's programs a test hands a command, as
//! `atomos <command> --programs <DIRECTORY>` names one (M3.41, Q-501): each
//! program in it a link to the file that stands for it -- a program built
//! elsewhere, or a test's stand-in -- under the name a release gives it.
//! The one way a test lays such a directory, so that no test makes its
//! links its own way.
//!
//! A test that hands the programs the effect stage builds names their
//! directory itself ([`crate::measured::programs`]); this is for the test
//! that hands others.

use std::path::{Path, PathBuf};

/// `directory`, made where it is not, holding for each of `programs` a link
/// under its name to the file it names: the directory a test hands
/// `--programs`. Each file is linked to by its absolute path, so that the
/// link leads to it from wherever the directory is read. And for each of
/// them the table says carries trees (`atomos_programs::Program::trees`),
/// one file of a test's below each of their places in the directory's
/// [`atomos_programs::DATA`], as the release gathers a tree there: a build
/// handed the directory reads the trees of every program it lays.
///
/// # Panics
///
/// Where the directory, a link or a tree cannot be made -- a name already
/// taken in it among them: a test lays a directory once.
#[must_use]
pub fn laid<'a>(
    directory: &Path,
    programs: impl IntoIterator<Item = (&'a str, &'a Path)>,
) -> PathBuf {
    std::fs::create_dir_all(directory).unwrap_or_else(|error| {
        panic!(
            "{}, the directory of a test's programs: {}",
            directory.display(),
            atomos_error::said(&error)
        )
    });
    for (name, file) in programs {
        trees_of(directory, name);
        let target = std::path::absolute(file)
            .unwrap_or_else(|error| panic!("{}: {}", file.display(), atomos_error::said(&error)));
        let link = directory.join(name);
        std::os::unix::fs::symlink(&target, &link).unwrap_or_else(|error| {
            panic!(
                "{} linked to {}: {}",
                link.display(),
                target.display(),
                atomos_error::said(&error)
            )
        });
    }
    directory.to_path_buf()
}

/// One file of a test's below each place of the trees the program `name`
/// carries, under `directory`'s [`atomos_programs::DATA`]: nothing for a
/// program that carries none, or that the table does not hold.
fn trees_of(directory: &Path, name: &str) {
    let trees =
        atomos_programs::program(name).map_or_else(Vec::new, atomos_programs::Program::trees);
    for (_, place) in trees {
        let tree = directory
            .join(atomos_programs::DATA)
            .join(place.trim_start_matches('/'));
        std::fs::create_dir_all(&tree)
            .and_then(|()| std::fs::write(tree.join("stand-in"), "a test's stand-in\n"))
            .unwrap_or_else(|error| {
                panic!(
                    "{}, a tree of {name}'s: {}",
                    tree.display(),
                    atomos_error::said(&error)
                )
            });
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::laid;

    #[test]
    fn each_program_is_a_link_under_its_name_to_the_file_it_names_from_anywhere() {
        // Technique: example -- two programs, one of them named by a path
        // relative to the working directory. Oracle: the links' targets,
        // absolute, and the bytes read through each.
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let stand_in = at.path().join("stand-in");
        std::fs::write(&stand_in, b"a program").expect("written");
        let relative = Path::new("Cargo.toml");
        let directory = laid(
            &at.path().join("programs"),
            [
                ("atomos-init", stand_in.as_path()),
                ("atomos-time", relative),
            ],
        );
        assert_eq!(directory, at.path().join("programs"));
        assert_eq!(
            std::fs::read_link(directory.join("atomos-init")).expect("a link"),
            stand_in
        );
        assert_eq!(
            std::fs::read(directory.join("atomos-init")).expect("read through it"),
            b"a program"
        );
        let time = std::fs::read_link(directory.join("atomos-time")).expect("a link");
        assert!(time.is_absolute(), "{}", time.display());
        assert_eq!(
            std::fs::read(directory.join("atomos-time")).expect("read through it"),
            std::fs::read(relative).expect("the file itself")
        );
    }

    #[test]
    fn a_program_that_carries_trees_is_laid_with_a_file_below_each_place() {
        // Technique: equivalence classes -- the atomos Shell, which carries
        // its data and its configuration, and a program that carries none.
        // Oracle: the table's places of the Shell's trees, `/usr/share/aosh`
        // and `/etc/aosh`, under the directory's `data`.
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let directory = laid(
            &at.path().join("programs"),
            [
                ("aosh", Path::new("/bin/true")),
                ("atomos-time", Path::new("/bin/true")),
            ],
        );
        for place in ["usr/share/aosh", "etc/aosh"] {
            assert_eq!(
                std::fs::read_to_string(directory.join("data").join(place).join("stand-in"))
                    .expect("a file of the tree"),
                "a test's stand-in\n"
            );
        }
        let laid: Vec<String> = std::fs::read_dir(directory.join("data"))
            .expect("the trees")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        assert_eq!(laid, ["etc", "usr"]);
    }

    #[test]
    fn a_tree_that_cannot_be_made_is_refused_naming_it_and_its_program() {
        // Technique: error guessing -- the trees' directory a file. Oracle:
        // the panic names the tree and the program.
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let directory = at.path().join("programs");
        std::fs::create_dir_all(&directory).expect("made");
        std::fs::write(directory.join("data"), b"").expect("a file in its place");
        let refused = std::panic::catch_unwind(|| {
            let _ = laid(&directory, [("aosh", Path::new("/bin/true"))]);
        })
        .expect_err("no tree");
        let said = refused
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(
            said.starts_with(&format!(
                "{}, a tree of aosh's: ",
                directory.join("data/usr/share/aosh").display()
            )),
            "{said}"
        );
    }

    #[test]
    fn a_name_laid_twice_is_refused_naming_its_link() {
        // Technique: error guessing -- the one way a link cannot be made in
        // a directory the test owns. Oracle: the panic names the link.
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let program = Path::new("/bin/true");
        let directory = at.path().join("programs");
        let _ = laid(&directory, [("atomos-init", program)]);
        let refused = std::panic::catch_unwind(|| {
            let _ = laid(&directory, [("atomos-init", program)]);
        })
        .expect_err("a name taken");
        let said = refused
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(
            said.starts_with(&format!(
                "{} linked to /bin/true: ",
                directory.join("atomos-init").display()
            )),
            "{said}"
        );
    }

    #[test]
    fn a_directory_that_cannot_be_made_is_refused_naming_it() {
        // Technique: error guessing -- the directory's place a file.
        // Oracle: the panic names the directory.
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let file = at.path().join("a-file");
        std::fs::write(&file, b"").expect("written");
        let directory = file.join("programs");
        let refused = std::panic::catch_unwind(|| {
            let _ = laid(&directory, [("atomos-init", Path::new("/bin/true"))]);
        })
        .expect_err("no directory");
        let said = refused
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(
            said.starts_with(&format!(
                "{}, the directory of a test's programs: ",
                directory.display()
            )),
            "{said}"
        );
    }

    #[test]
    fn a_file_named_by_no_path_is_refused() {
        // Technique: boundary -- the empty path, the one path that has no
        // absolute form. Oracle: the panic says why.
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let refused = std::panic::catch_unwind(|| {
            let _ = laid(
                &at.path().join("programs"),
                [("atomos-init", Path::new(""))],
            );
        })
        .expect_err("no path");
        let said = refused
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(
            said.starts_with(": ") && said.contains("empty path"),
            "{said}"
        );
    }
}
