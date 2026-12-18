// SPDX-License-Identifier: GPL-3.0-or-later

//! What the tests do to files: their permissions, to make a directory or a
//! file refuse what the program asks of it.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// Sets `path`'s permission bits.
pub(crate) fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_journal::said(&error)));
}
