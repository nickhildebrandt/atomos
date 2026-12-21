// SPDX-License-Identifier: Apache-2.0

//! What the build scripts share to work out a cache epoch from source (§13):
//! the files under a place, in a fixed order, the crates a manifest links
//! ([`manifest`]) and the versions the lock pins them at ([`lock`]), and
//! FNV-1a over their bytes.
//!
//! `atomos-engine`'s build script works out what invalidates the folded base
//! tree, a kept step, a block, an index and a rescue shell; `atomos-modules'`
//! what invalidates each module's results. Both read the same files the same
//! way and hash them alike, and code two build scripts share is written once,
//! in a build-dependency crate (§5d rule 8). It is only ever a
//! `[build-dependencies]` entry, and depends on nothing of this project.
//!
//! **No semantics**: a moved comment changes an epoch. A rebuild is seconds;
//! a stale result is a wrong image.
//!
//! It stops nothing itself: a file it cannot read is an [`Error`], and
//! the build script that asked stops the build over it, saying which epoch
//! could not be worked out -- read as nothing, a source would keep its epoch
//! while its contents changed.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod lock;
pub mod manifest;
mod toml;

use std::path::{Path, PathBuf};

/// Where the hash starts: FNV-1a's offset basis.
pub const START: u64 = 0xcbf2_9ce4_8422_2325;

/// A source that could not be read.
#[derive(Debug, thiserror::Error)]
#[error("{} cannot be read", path.display())]
pub struct Error {
    /// The file or directory.
    pub path: PathBuf,
    /// Why not.
    pub source: std::io::Error,
}

/// FNV-1a over some bytes, continuing from `carried`.
///
/// Written here rather than taken from a crate, because what an epoch needs
/// is a number that changes when the bytes do, not a cryptographic one: it
/// goes into a SHA-256 cache key, which is where the strength is.
#[must_use]
pub fn hash(bytes: &[u8], mut carried: u64) -> u64 {
    for byte in bytes {
        carried ^= u64::from(*byte);
        carried = carried.wrapping_mul(0x0000_0100_0000_01b3);
    }
    carried
}

/// The epoch of some sources: the package version, then every file under
/// each in turn ([`files`]) -- a crate's `src/` holds Rust alone (§5d rule
/// 7), its `data/` what it compiles in -- hashed from [`START`].
///
/// # Errors
///
/// [`Error`], for the first source or file that cannot be read.
pub fn of(version: &str, sources: &[impl AsRef<Path>]) -> Result<u64, Error> {
    let mut carried = hash(version.as_bytes(), START);
    for source in sources {
        for file in files(source.as_ref())? {
            carried = hash(&read(&file)?, carried);
        }
    }
    Ok(carried)
}

/// A file, or every `.rs` file under a directory, in a fixed order: a hash
/// that depended on the order a directory was read in would differ between
/// machines.
///
/// # Errors
///
/// [`Error`], for a directory that cannot be listed.
pub fn rust_files(root: &Path) -> Result<Vec<PathBuf>, Error> {
    let mut found = files(root)?;
    found.retain(|path| path.extension().is_some_and(|kind| kind == "rs"));
    Ok(found)
}

/// A file, or every file under a directory, in a fixed order: what a crate
/// compiles in from its `data/` (§5d rule 7) is as much its source as its
/// Rust.
///
/// # Errors
///
/// [`Error`], for a directory that cannot be listed.
pub fn files(root: &Path) -> Result<Vec<PathBuf>, Error> {
    if root.is_file() {
        return Ok(vec![root.to_path_buf()]);
    }
    let mut found = Vec::new();
    let mut left = vec![root.to_path_buf()];
    while let Some(directory) = left.pop() {
        let entries = std::fs::read_dir(&directory).map_err(|source| Error {
            path: directory.clone(),
            source,
        })?;
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if path.is_dir() {
                left.push(path);
            } else {
                found.push(path);
            }
        }
    }
    found.sort();
    Ok(found)
}

/// A file's bytes.
///
/// # Errors
///
/// [`Error`].
pub fn read(path: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(|source| Error {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{START, files, hash, of, read, rust_files};

    #[test]
    fn the_hash_is_fnv_1a() {
        // FNV-1a's published values for the empty string and for "a".
        assert_eq!(hash(b"", START), 0xcbf2_9ce4_8422_2325);
        assert_eq!(hash(b"a", START), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(hash(b"b", hash(b"a", START)), hash(b"ab", START));
    }

    #[test]
    fn the_rust_files_under_a_place_are_found_in_one_order_and_nothing_else() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-epoch-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        std::fs::create_dir_all(root.join("b/c")).expect("made");
        for (name, text) in [
            ("b/c/d.rs", "d"),
            ("a.rs", "a"),
            ("b/z.rs", "z"),
            ("notes.md", "not rust"),
        ] {
            std::fs::write(root.join(name), text).expect("written");
        }
        let found: Vec<String> = rust_files(root)
            .expect("found")
            .iter()
            .map(|path| {
                path.strip_prefix(root)
                    .expect("under it")
                    .display()
                    .to_string()
            })
            .collect();
        assert_eq!(found, ["a.rs", "b/c/d.rs", "b/z.rs"]);
        let file = root.join("a.rs");
        assert_eq!(
            rust_files(&file).expect("found"),
            std::slice::from_ref(&file)
        );
        assert_eq!(files(&file).expect("found"), [file]);
        let every: Vec<String> = files(root)
            .expect("found")
            .iter()
            .map(|path| {
                path.strip_prefix(root)
                    .expect("under it")
                    .display()
                    .to_string()
            })
            .collect();
        assert_eq!(every, ["a.rs", "b/c/d.rs", "b/z.rs", "notes.md"]);

        let directory = root.display().to_string();
        let epoch = of("0.1.0", &[&directory]).expect("worked out");
        let by_hand = [b"a".as_slice(), b"d", b"z", b"not rust"]
            .iter()
            .fold(hash(b"0.1.0", START), |carried, bytes| hash(bytes, carried));
        assert_eq!(epoch, by_hand);
        assert_ne!(epoch, of("0.2.0", &[&directory]).expect("worked out"));
    }

    #[test]
    fn a_source_that_cannot_be_read_is_named() {
        let missing = Path::new("/nonexistent/atomos-epoch");
        let refused = rust_files(missing).expect_err("no such directory");
        assert_eq!(
            refused.to_string(),
            "/nonexistent/atomos-epoch cannot be read"
        );
        assert!(read(missing).is_err());
        assert!(files(missing).is_err());
        assert!(of("0.1.0", &[missing]).is_err());

        let temporary = tempfile::Builder::new()
            .prefix("atomos-epoch-")
            .tempdir()
            .expect("a directory of the test's own");
        let directory = temporary.path().join("unlisted.rs");
        std::fs::create_dir(&directory).expect("made");
        let unreadable = temporary.path().join("unreadable.rs");
        std::os::unix::fs::symlink("nowhere", &unreadable).expect("linked");
        let refused =
            of("0.1.0", &[&temporary.path().display().to_string()]).expect_err("a dangling link");
        assert_eq!(refused.path, unreadable);
    }
}
