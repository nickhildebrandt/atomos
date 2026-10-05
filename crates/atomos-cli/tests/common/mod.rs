// SPDX-License-Identifier: Apache-2.0

//! What the cli's tests share.

use std::path::{Path, PathBuf};

/// A directory of one test's own, gone when the test is.
///
/// Named by the process as well as by the test, so that two runs of the suite
/// at once — a coverage run beside an ordinary one — do not empty each
/// other's directories half-way through.
pub(crate) struct Workspace(PathBuf);

impl Workspace {
    pub(crate) fn new(name: &str) -> Self {
        let at = std::env::temp_dir().join(format!("atomos-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&at);
        std::fs::create_dir_all(&at).expect("a writable temporary directory");
        Self(at)
    }
}

impl std::ops::Deref for Workspace {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
