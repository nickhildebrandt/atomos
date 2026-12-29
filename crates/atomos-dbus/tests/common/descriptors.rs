// SPDX-License-Identifier: Apache-2.0

//! Descriptors a test passes beside a message: a file of the test's own,
//! and what one holds read back.

use std::io::{Read as _, Seek as _, Write as _};
use std::os::fd::OwnedFd;

/// A descriptor of a file holding `contents`, at its start.
pub(crate) fn file(contents: &[u8]) -> OwnedFd {
    let mut file = atomos_syscall_process::temporary::unnamed_file().expect("a file");
    file.write_all(contents).expect("written");
    file.rewind().expect("rewound");
    file.into()
}

/// What the file of `descriptor` holds, from where it is.
pub(crate) fn contents(descriptor: OwnedFd) -> Vec<u8> {
    let mut contents = Vec::new();
    std::fs::File::from(descriptor)
        .read_to_end(&mut contents)
        .expect("read");
    contents
}
