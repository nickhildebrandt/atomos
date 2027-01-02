// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `crates/tempfile/src/lib.rs`; its temporary file and
//! directory cut, which the Shell's tests now take from atomos's one
//! temporary directory, its errors' `Result`s written with both parameters
//! and its bindings named; what the atomic replace of `fs.rs` still calls
//! kept until that file takes atomos's replacement (block U3), with this
//! crate.
//!
//! A file made under a name no other file has, beside the file it is to
//! replace:
//!
//! ```
//! use std::ffi::OsString;
//!
//! use atomos_aosh_tempfile::{create_file_with_retry, random_filename};
//!
//! let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
//! let name = random_filename(OsString::from("example."));
//! assert_eq!(name.len(), "example.".len() + 10);
//! let (path, made) = create_file_with_retry(|| directory.join("absent").join(&name));
//! assert!(made.is_err(), "no file is made in a directory that is not there");
//! assert!(path.starts_with(directory));
//! ```

#![forbid(unsafe_code)]

use std::{
    ffi::OsString,
    fs::{File, OpenOptions},
    io::{self, ErrorKind},
    path::PathBuf,
};

use rand::distr::{Alphanumeric, Distribution as _};

/// The number of random characters a name made by [`random_filename`] ends in.
const SUFFIX_LENGTH: usize = 10;

/// `prefix` followed by ten alphanumeric ASCII characters drawn at random.
#[must_use]
pub fn random_filename(mut prefix: OsString) -> OsString {
    let random_part: String = Alphanumeric
        .sample_iter(&mut rand::rng())
        .take(SUFFIX_LENGTH)
        .map(char::from)
        .collect();
    prefix.push(random_part);
    prefix
}

/// A new file, made at the path `generate_path` gives and opened to read and write: where a file
/// is there already, `generate_path` is asked again, until a file is made or another error
/// comes. The path last tried, and the file or that error.
pub fn create_file_with_retry(
    generate_path: impl Fn() -> PathBuf,
) -> (PathBuf, Result<File, io::Error>) {
    loop {
        let path = generate_path();
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => return (path, Ok(file)),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return (path, Err(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, ffi::OsString, path::PathBuf};

    use super::{SUFFIX_LENGTH, create_file_with_retry, random_filename};

    /// Verifies: REQ-SHELL-467. Technique: partition. Oracle: specification (the name is the
    /// prefix and ten alphanumeric ASCII characters).
    #[test]
    fn a_random_name_is_its_prefix_and_ten_alphanumeric_characters() {
        let name = random_filename(OsString::from("prefix."));
        let name = name.to_str().expect("ASCII");
        let suffix = name.strip_prefix("prefix.").expect("the prefix first");
        assert_eq!(suffix.len(), SUFFIX_LENGTH);
        assert!(suffix.bytes().all(|byte| byte.is_ascii_alphanumeric()));
    }

    /// Verifies: REQ-SHELL-467. Technique: state-transition (a path taken, then a path in a
    /// directory that is not there). Oracle: specification (`open(2)` with `O_CREAT | O_EXCL`
    /// answers `EEXIST` for a path taken, which is tried again, and `ENOENT` for a missing
    /// directory, which ends the tries).
    #[test]
    fn a_taken_path_is_tried_again_and_another_error_ends_the_tries() {
        let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let asked = Cell::new(0);
        let (path, made) = create_file_with_retry(|| {
            asked.set(asked.get() + 1);
            if asked.get() == 1 {
                directory.join("Cargo.toml")
            } else {
                directory.join("absent").join("file")
            }
        });
        assert_eq!(asked.get(), 2);
        assert_eq!(
            made.map(drop).map_err(|error| error.kind()),
            Err(std::io::ErrorKind::NotFound)
        );
        assert!(path.ends_with("absent/file"));
    }
}
