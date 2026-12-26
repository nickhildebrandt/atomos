// SPDX-License-Identifier: GPL-3.0-or-later

//! This test program linked under another program's name: started under
//! the decode helper's, it is the helper -- confined and answering as the
//! installed one, by `atomos-picture-loader`'s own library -- so that the
//! windows a test opens decode every picture through a real helper.

use std::path::{Path, PathBuf};

/// The helper's name: this program, started under it, is the decode
/// helper.
pub(crate) const HELPER: &str = "atomos-picture-loader";

/// The helper's `main`, as `atomos-picture-loader` runs it.
pub(crate) fn helper() -> ! {
    let mut given = atomos_picture_loader::given();
    atomos_picture_loader::confine();
    atomos_picture_loader::work(&mut given);
    std::process::exit(0);
}

/// This program linked under the helper's name, in the target directory:
/// the helper the tests' windows start.
pub(crate) fn helper_path() -> PathBuf {
    linked_as(HELPER)
}

/// This program linked under `name`, in the target directory.
pub(crate) fn linked_as(name: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("image-viewer-linked-{}", std::process::id()))
        .join(name);
    if !path.exists() {
        let program = std::env::current_exe()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        // A hard link, never a copy: a copy written by this process could
        // be held open for writing by a fork on another thread when it is
        // started (§5d rule 36). The target directory is one file system.
        std::fs::hard_link(&program, &path)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    path
}
