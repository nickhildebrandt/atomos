// SPDX-License-Identifier: Apache-2.0

//! What the crate's oracle tests share: a directory of a test's own for the
//! files a program reads, and the pinned programs they ask.

use std::ffi::OsStr;
use std::path::PathBuf;

/// A directory of a test's own, under the target's, gone again afterwards.
pub(crate) struct Scratch(tempfile::TempDir);

impl Scratch {
    /// A directory whose name begins with `name`.
    pub(crate) fn new(name: &str) -> Self {
        Self(
            tempfile::Builder::new()
                .prefix(&format!("atomos-pki-{name}-"))
                .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .expect("a scratch directory"),
        )
    }

    /// `contents` written as the file `name` in it, and its path.
    pub(crate) fn file(&self, name: &str, contents: impl AsRef<[u8]>) -> PathBuf {
        let path = self.0.path().join(name);
        std::fs::write(&path, contents).expect("written");
        path
    }
}

/// What the pinned `program` says to `arguments`, its output and its errors
/// in one text, and whether it was content: Debian's program, pinned
/// (decision 0077), as an image installs it -- its `openssl`, what the
/// machines that are handed the certificates verify them with, and `GnuTLS`'s
/// `certtool`, an implementation of X.509 apart from the OpenSSL atomos
/// binds.
pub(crate) fn pinned(program: &str, arguments: &[&OsStr]) -> (bool, String) {
    let out = atomos_testkit::run::pinned(program)
        .args(arguments)
        .output()
        .expect("unshare runs");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}
