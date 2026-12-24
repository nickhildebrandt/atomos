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
/// link leads to it from wherever the directory is read.
///
/// # Panics
///
/// Where the directory or a link cannot be made -- a name already taken in
/// it among them: a test lays a directory once.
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
