// SPDX-License-Identifier: GPL-3.0-or-later

//! Another program's write into a document's file, as the window tests and
//! the full disk's tests make it behind the editor's back.

use std::path::Path;

/// What the second writer, another program, writes into the file.
pub(crate) const SECOND_WRITER: &[u8] = b"Von einem anderen Programm geschrieben.\n";

/// Writes [`SECOND_WRITER`] into the file at `path` as another program
/// does, in its own inode, its modification time set apart from the time
/// read -- the clock may not have moved on since, and the stamp's entity
/// tag is made of that time -- before the file is closed.
pub(crate) fn second_write(path: &Path) {
    let mut file = std::fs::File::create(path)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::io::Write::write_all(&mut file, SECOND_WRITER)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    file.set_modified(std::time::SystemTime::UNIX_EPOCH)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}
