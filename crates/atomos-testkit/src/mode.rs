// SPDX-License-Identifier: Apache-2.0

//! The mode a test gives a file or a directory: the one place a test sets
//! permission bits, and an execute bit on nothing but a directory
//! (CONTRIBUTING.md §5d rule 36).
//!
//! A file a test starts, or hands a program to start, is written by a
//! process of its own -- [`crate::executable::write`], or a program copied
//! by [`crate::executable::alone`] -- never through a descriptor of the test
//! process. Every program another test thread starts is a fork that carries
//! a copy of each open descriptor until it executes, and the kernel refuses
//! to execute a file any process holds open for writing: started in that
//! window, it fails as busy (ETXTBSY, rust-lang/rust#114554), and the
//! verdict is the harness's, not the code's. The executable module says
//! why each other way out falls short.
//!
//! So the standard library's ways for the test process to give a file an
//! execute bit -- `PermissionsExt::from_mode` and `set_mode`,
//! `OpenOptionsExt::mode`, and `std::fs::copy`, which keeps an executable's
//! mode -- are refused everywhere by their rows of the owner table,
//! `ci/owners.tsv` (Clippy's `disallowed-methods`), and a test sets a mode
//! here instead, where an execute bit on anything but a directory fails the
//! test that gives it, naming the way that is. A directory takes any mode:
//! it is searched, never started, and a test makes one unsearchable to see
//! a program refused, or searchable again to take it away.
//!
//! What it does not reach, held by review: a mode copied from another
//! file's own metadata, `set_permissions(to, metadata(from)?.permissions())`,
//! which names no mode; atomos-syscall's own calls that take a mode; and a
//! file the test process makes executable by any other means than these.

use std::fs::{File, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

/// The bits that let someone execute a file.
const EXECUTE: u32 = 0o111;

/// The mode of what is at `path` set to `mode`, a link followed as
/// [`std::fs::set_permissions`] follows it.
///
/// # Errors
///
/// Where `path` cannot be read or its mode cannot be set.
///
/// # Panics
///
/// Where `mode` lets someone execute what is at `path` and it is no
/// directory: a file a test starts is written by a process of its own.
#[track_caller]
#[expect(
    clippy::disallowed_methods,
    reason = "the one way a test gives a path its mode, refusing an execute bit on a file \
              (§5d rule 36)"
)]
pub fn set(path: impl AsRef<Path>, mode: u32) -> Result<(), io::Error> {
    let path = path.as_ref();
    if mode & EXECUTE != 0 && !std::fs::metadata(path)?.is_dir() {
        refused(&path.display().to_string(), mode);
    }
    std::fs::set_permissions(path, Permissions::from_mode(mode))
}

/// The mode of the open `file` set to `mode`.
///
/// # Errors
///
/// Where the file's kind cannot be read or its mode cannot be set.
///
/// # Panics
///
/// Where `mode` lets someone execute `file` and it is no directory, as
/// [`set`].
#[track_caller]
#[expect(
    clippy::disallowed_methods,
    reason = "the one way a test gives an open file its mode, refusing an execute bit on a file \
              (§5d rule 36)"
)]
pub fn set_open(file: &File, mode: u32) -> Result<(), io::Error> {
    if mode & EXECUTE != 0 && !file.metadata()?.is_dir() {
        refused("an open file", mode);
    }
    file.set_permissions(Permissions::from_mode(mode))
}

/// `options`, the file they create made with `mode`.
///
/// # Panics
///
/// Where `mode` lets someone execute the file: what `options` open is no
/// directory, and a file a test starts is written by a process of its own.
#[track_caller]
#[expect(
    clippy::disallowed_methods,
    reason = "the one way a test creates a file with its mode, refusing an execute bit \
              (§5d rule 36)"
)]
pub fn creating(options: &mut OpenOptions, mode: u32) -> &mut OpenOptions {
    if mode & EXECUTE != 0 {
        refused("a file opened", mode);
    }
    options.mode(mode)
}

/// The file at `from` copied to `to`, its mode with it, as
/// [`std::fs::copy`] copies it: the bytes copied.
///
/// # Errors
///
/// Where `from` cannot be read, or `to` cannot be written.
///
/// # Panics
///
/// Where the file at `from` is one someone may execute: a program a test
/// needs is copied alone by [`crate::executable::alone`], or written by
/// [`crate::executable::write`].
#[track_caller]
#[expect(
    clippy::disallowed_methods,
    reason = "the one way a test copies a file, refusing a program (§5d rule 36)"
)]
pub fn copied(from: impl AsRef<Path>, to: impl AsRef<Path>) -> Result<u64, io::Error> {
    let from = from.as_ref();
    let source = std::fs::metadata(from)?;
    if source.is_file() && source.permissions().mode() & EXECUTE != 0 {
        refused(
            &format!("{}, a copy of a program,", from.display()),
            source.permissions().mode() & 0o7777,
        );
    }
    std::fs::copy(from, to)
}

/// The test failing as it gives `what` an execute bit by `mode`.
#[track_caller]
fn refused(what: &str, mode: u32) -> ! {
    panic!(
        "{what} would be executable at mode {mode:o}, through a descriptor of the test \
         process, which a fork on another thread can hold open for writing when it is \
         started: write it by a process of its own, atomos_testkit::executable::write \
         (CONTRIBUTING.md §5d rule 36)"
    )
}

#[cfg(test)]
mod tests {
    use std::fs::{File, OpenOptions};
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use super::{copied, creating, set, set_open};

    /// A directory of the test's own.
    fn directory() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-mode-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// The permission bits of what is at `path`.
    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path).expect("there").permissions().mode() & 0o7777
    }

    /// Verifies: REQ-CI-646. Technique: partition. Oracle: observation.
    ///
    /// A file, and a mode with no execute bit; the mode stat(2) reads back
    /// afterwards, by path and by an open file.
    #[test]
    fn a_file_is_given_a_mode_without_an_execute_bit() {
        let directory = directory();
        let file = directory.path().join("file");
        std::fs::write(&file, "x").expect("written");
        set(&file, 0o600).expect("its mode");
        assert_eq!(mode_of(&file), 0o600);
        let open = std::fs::File::open(&file).expect("opened");
        set_open(&open, 0o444).expect("its mode");
        assert_eq!(mode_of(&file), 0o444);
    }

    /// Verifies: REQ-CI-646. Technique: partition. Oracle: observation.
    ///
    /// A directory, and a mode with an execute bit and one with none; the
    /// mode stat(2) reads back afterwards.
    #[test]
    fn a_directory_is_given_any_mode_with_or_without_an_execute_bit() {
        let directory = directory();
        let inner = directory.path().join("inner");
        std::fs::create_dir(&inner).expect("made");
        set(&inner, 0o755).expect("searchable");
        assert_eq!(mode_of(&inner), 0o755);
        set(&inner, 0o000).expect("unsearchable");
        assert_eq!(mode_of(&inner), 0o000);
        set(&inner, 0o700).expect("its owner's again");
        assert_eq!(mode_of(&inner), 0o700);
    }

    /// Verifies: REQ-CI-646. Technique: partition. Oracle: specification.
    ///
    /// A file, and a mode with an execute bit: by §5d rule 36 the test fails,
    /// naming the way a file a test starts is written.
    #[test]
    #[should_panic(expected = "atomos_testkit::executable::write")]
    fn a_file_given_an_execute_bit_fails_the_test() {
        let directory = directory();
        let file = directory.path().join("file");
        std::fs::write(&file, "#!/bin/sh\n").expect("written");
        let _ = set(&file, 0o755);
    }

    /// Verifies: REQ-CI-646. Technique: partition. Oracle: specification.
    ///
    /// An open file, and a mode with an execute bit: by §5d rule 36 the test
    /// fails, naming the way a file a test starts is written.
    #[test]
    #[should_panic(expected = "atomos_testkit::executable::write")]
    fn an_open_file_given_an_execute_bit_fails_the_test() {
        let directory = directory();
        let file = File::create(directory.path().join("file")).expect("created");
        let _ = set_open(&file, 0o700);
    }

    /// Verifies: REQ-CI-646. Technique: partition. Oracle: specification.
    ///
    /// A file created, and a mode with an execute bit: by §5d rule 36 the
    /// test fails, naming the way a file a test starts is written.
    #[test]
    #[should_panic(expected = "atomos_testkit::executable::write")]
    fn a_file_created_with_an_execute_bit_fails_the_test() {
        let _ = creating(&mut OpenOptions::new(), 0o700);
    }

    /// Verifies: REQ-CI-646. Technique: partition. Oracle: observation.
    ///
    /// A file created, and a mode with no execute bit; the mode stat(2)
    /// reads back.
    #[test]
    fn a_file_created_without_an_execute_bit_has_its_mode() {
        let directory = directory();
        let file = directory.path().join("file");
        let _created = creating(OpenOptions::new().write(true).create_new(true), 0o600)
            .open(&file)
            .expect("created");
        assert_eq!(mode_of(&file), 0o600);
    }

    /// Verifies: REQ-CI-646. Technique: partition. Oracle: specification.
    ///
    /// A source with an execute bit: by §5d rule 36 the test fails, naming
    /// the way a program a test starts is written.
    #[test]
    #[should_panic(expected = "atomos_testkit::executable::write")]
    fn a_copy_of_a_program_fails_the_test() {
        let directory = directory();
        let program = directory.path().join("program");
        crate::executable::write(&program, "#!/bin/sh\n", 0o755);
        let _ = copied(&program, directory.path().join("copy"));
    }

    /// Verifies: REQ-CI-646. Technique: partition. Oracle: relation.
    ///
    /// A source with no execute bit, its copy held against the source
    /// itself: the copy holds its bytes and its mode, and the count returned
    /// is the bytes' length.
    #[test]
    fn a_copy_of_a_plain_file_holds_its_bytes_and_its_mode() {
        let directory = directory();
        let (from, to) = (directory.path().join("from"), directory.path().join("to"));
        std::fs::write(&from, "plain\n").expect("written");
        set(&from, 0o640).expect("its mode");
        assert_eq!(copied(&from, &to).expect("copied"), 6);
        assert_eq!(std::fs::read(&to).expect("the copy"), b"plain\n");
        assert_eq!(mode_of(&to), 0o640);
    }
}
