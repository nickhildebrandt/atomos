// SPDX-License-Identifier: Apache-2.0

//! A Git checkout's index a test writes (`gitformat-index(5)`): the one
//! writer of the format in atomos, for the tests of what reads one --
//! `atomos_git_object::index`, and the input check and the copy that judge
//! a checkout's sources by what Git records (roadmap M2.42) -- so that a
//! test lays a checkout's record without running `git`, and a checkout
//! under any umask is one a test makes in its own directory.
//!
//! What it writes is what Git writes of the same entries, but for what
//! Git keeps of the files on disk: versions 2 and 4, every entry one
//! version of its path (stage 0) in Git's order, its times, device, inode,
//! owner, group and size zero -- Git compares a file on disk with them, and
//! records nothing by them -- its object's name Git's name of a blob whose
//! bytes are its path, and the trailer the SHA-1 of what it closes.
//!
//! A test's directory lies in the developer's checkout of atomos, whose
//! index the reader would otherwise find above it: [`Checkout`] is a
//! directory of a test's own in a checkout of its own, whose index records
//! nothing, so that what Git records of it is the test's alone.

use std::path::{Path, PathBuf};

use atomos_cryptography::digest::{GitHashing, git_object_name};

/// A file Git records as not executable (`100644`).
pub const FILE: u32 = 0o100_644;

/// A file Git records as executable (`100755`).
pub const EXECUTABLE: u32 = 0o100_755;

/// A symbolic link (`120000`).
pub const LINK: u32 = 0o120_000;

/// The bits of an entry's flags that hold its path's length.
const NAME_LENGTH: usize = 0x0fff;

/// The index of `version`, 2 or 4, that records each of `entries`, a path
/// below the checkout's top and the mode an index records of it
/// ([`FILE`], [`EXECUTABLE`], [`LINK`]), in any order.
///
/// # Panics
///
/// For another version, and for 2^32 entries or more: a test's mistake.
#[must_use]
pub fn written(entries: &[(&[u8], u32)], version: u32) -> Vec<u8> {
    assert!(
        matches!(version, 2 | 4),
        "versions 2 and 4 are written, not {version}"
    );
    let mut sorted = entries.to_vec();
    sorted.sort_unstable();
    sorted.dedup_by(|(this, _), (before, _)| this == before);
    let mut index = b"DIRC".to_vec();
    index.extend_from_slice(&version.to_be_bytes());
    index.extend_from_slice(
        &u32::try_from(sorted.len())
            .expect("a test's entries are fewer than 2^32")
            .to_be_bytes(),
    );
    let mut previous: &[u8] = &[];
    for &(path, mode) in &sorted {
        let start = index.len();
        // Its times, device and inode.
        index.extend_from_slice(&[0; 24]);
        index.extend_from_slice(&mode.to_be_bytes());
        // Its owner, group and size.
        index.extend_from_slice(&[0; 12]);
        let mut blob = format!("blob {}\0", path.len()).into_bytes();
        blob.extend_from_slice(path);
        index.extend_from_slice(&git_object_name(&blob));
        let flags = u16::try_from(path.len().min(NAME_LENGTH)).expect("twelve bits");
        index.extend_from_slice(&flags.to_be_bytes());
        if version == 4 {
            let kept = previous
                .iter()
                .zip(path)
                .take_while(|(before, this)| before == this)
                .count();
            index.extend_from_slice(&varint(previous.len() - kept));
            index.extend_from_slice(&path[kept..]);
            index.push(0);
        } else {
            index.extend_from_slice(path);
            index.push(0);
            while (index.len() - start) % 8 != 0 {
                index.push(0);
            }
        }
        previous = path;
    }
    let mut trailer = GitHashing::index();
    trailer.update(&index);
    index.extend_from_slice(&trailer.finish());
    index
}

/// A checkout at `directory`, a directory of the test's own: its Git
/// directory `.git` made, and in it the index of version 2 that records
/// each of `entries` as [`written`] writes it -- nothing else of a
/// repository, which no reader of a checkout's record asks for.
///
/// # Panics
///
/// Where the directory or the index cannot be written: a test's failure.
pub fn recorded(directory: &Path, entries: &[(&str, u32)]) {
    let git = directory.join(".git");
    std::fs::create_dir_all(&git).expect("the checkout's Git directory is made");
    let entries: Vec<(&[u8], u32)> = entries
        .iter()
        .map(|&(path, mode)| (path.as_bytes(), mode))
        .collect();
    std::fs::write(git.join("index"), written(&entries, 2)).expect("the index is written");
}

/// A directory of a test's own (§5d rule 31), `checkout` below the top of
/// a checkout of its own whose index records nothing ([`recorded`]): what
/// Git records of it is nothing, until the test lays its own record in it
/// or above it -- never the record of the checkout the test's directory
/// lies in. Both are gone with it.
#[derive(Debug)]
pub struct Checkout {
    /// The checkout's top, which holds its `.git`.
    top: tempfile::TempDir,
    /// The directory the test works in, below the top.
    path: PathBuf,
}

impl Checkout {
    /// A checkout made in the directory `within`, its top's name beginning
    /// with `prefix`.
    ///
    /// # Panics
    ///
    /// Where a directory or the index cannot be written: a test's failure.
    #[must_use]
    pub fn new(within: &Path, prefix: &str) -> Self {
        let top = tempfile::Builder::new()
            .prefix(prefix)
            .tempdir_in(within)
            .expect("a directory of the test's own");
        recorded(top.path(), &[]);
        let path = top.path().join("checkout");
        std::fs::create_dir(&path).expect("the directory below the checkout's top");
        Self { top, path }
    }

    /// The directory the test works in.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The checkout's top, which holds its `.git`.
    #[must_use]
    pub fn top(&self) -> &Path {
        self.top.path()
    }
}

/// `value` as version 4 writes the length an entry takes away of the path
/// before it: seven bits a byte, the highest set on each but the last, each
/// continuation one less before it is shifted (Git's `encode_varint`).
fn varint(value: usize) -> Vec<u8> {
    let mut written = vec![u8::try_from(value & 0x7f).expect("seven bits")];
    let mut rest = value >> 7;
    while rest > 0 {
        rest -= 1;
        written.push(0x80 | u8::try_from(rest & 0x7f).expect("seven bits"));
        rest >>= 7;
    }
    written.reverse();
    written
}
