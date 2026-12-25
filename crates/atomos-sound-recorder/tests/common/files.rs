// SPDX-License-Identifier: GPL-3.0-or-later

//! What the tests do to files: their permissions, to make a directory or a
//! file refuse what the program asks of it.
use std::path::Path;

/// Sets `path`'s permission bits.
pub(crate) fn chmod(path: &Path, mode: u32) {
    atomos_testkit::mode::set(path, mode)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
}
