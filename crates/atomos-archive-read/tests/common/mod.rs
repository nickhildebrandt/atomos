// SPDX-License-Identifier: Apache-2.0

//! What the readers' tests share: a directory of the test's own, a
//! fixture's bytes, streams that fail as a disk or a pipe fails
//! ([`streams`]), and Debian's programs the oracles ask ([`oracle`]).

#![allow(
    dead_code,
    unused_imports,
    reason = "each test file uses a part of what is shared"
)]

pub(crate) mod oracle;
mod streams;

pub(crate) use streams::{Failing, FailingAfter, Full, Interrupted};

/// A directory of the test's own (§5d rule 31), named after `name`.
pub(crate) fn place(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("atomos-archive-{name}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The directory of the fixtures of `topic`: `tar`, `zip` or `rar`.
pub(crate) fn fixtures(topic: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(topic)
}

/// The directory of the 7z archives 7-Zip made of the 7z tests' sources,
/// which the reader program's tests read too: the crate's `data/7z`, as
/// what two crates need lies (§5d rule 7).
pub(crate) fn made_by_7_zip() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("data/7z")
}

/// The bytes of the 7z archive `name` 7-Zip made.
pub(crate) fn seven_zip_archive(name: &str) -> Vec<u8> {
    let path = made_by_7_zip().join(name);
    std::fs::read(&path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
}

/// The bytes of the fixture `name` of `topic`: `tar`, `zip` or `rar`.
pub(crate) fn fixture(topic: &str, name: &str) -> Vec<u8> {
    let path = fixtures(topic).join(name);
    std::fs::read(&path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
}
