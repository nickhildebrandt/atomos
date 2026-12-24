// SPDX-License-Identifier: Apache-2.0

//! What the archive tests share: a directory of the test's own, a
//! fixture's bytes, streams that fail as a disk or a pipe fails
//! ([`streams`]), and Debian's programs the oracles ask ([`oracle`]).

#![allow(
    dead_code,
    unused_imports,
    reason = "each test file uses a part of what is shared"
)]

pub(crate) mod oracle;
mod streams;

pub(crate) use streams::{Failing, FailingAfter, Full, Interrupted, Unflushable};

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

/// The bytes of the fixture `name` of `topic`: `tar`, `zip` or `rar`.
pub(crate) fn fixture(topic: &str, name: &str) -> Vec<u8> {
    let path = fixtures(topic).join(name);
    std::fs::read(&path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
}
