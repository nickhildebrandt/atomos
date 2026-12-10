// SPDX-License-Identifier: Apache-2.0

//! What the cli's tests share.

use std::path::Path;

/// A directory of one test's own, gone when the test is.
///
/// Its name ends in letters of chance, so that two runs of the suite at once
/// -- a coverage run beside an ordinary one -- never share one.
pub(crate) struct Workspace(tempfile::TempDir);

impl Workspace {
    pub(crate) fn new(name: &str) -> Self {
        Self(
            tempfile::Builder::new()
                .prefix(&format!("atomos-cli-{name}-"))
                .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .expect("a directory of the test's own"),
        )
    }
}

impl std::ops::Deref for Workspace {
    type Target = Path;

    fn deref(&self) -> &Path {
        self.0.path()
    }
}
