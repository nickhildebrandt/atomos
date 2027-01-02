// SPDX-License-Identifier: GPL-3.0-or-later

//! The directory a test keeps its files in.

/// A test's directory, under Cargo's directory for the tests' files.
pub(crate) fn directory() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory")
}
