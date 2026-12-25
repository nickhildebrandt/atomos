// SPDX-License-Identifier: Apache-2.0

//! What the tests of the driver that lay a workspace of their own share:
//! a file of it written, its directories made on the way.

use std::path::Path;

/// `text` written at `path` below `root`, the directories on the way made.
pub(crate) fn write(root: &Path, path: &str, text: &str) {
    let path = root.join(path);
    std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
    std::fs::write(path, text).expect("written");
}
