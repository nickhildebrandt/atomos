// SPDX-License-Identifier: Apache-2.0

//! A directory of a test's own, removed when the test ends (§5d rule 31,
//! decision 0052).

/// A directory under the build's temporary directory for tests.
pub(crate) fn workspace() -> tempfile::TempDir {
    tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory")
}
