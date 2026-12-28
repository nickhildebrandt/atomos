// SPDX-License-Identifier: Apache-2.0

//! A saved file put on the disk: the one way atomos replaces a file's
//! content (`atomos-syscall-process`'s replacement, CONTRIBUTING §5d rule
//! 52) -- the whole new file written beside the old, synced, given its
//! name, the directory synced -- so that at every point a save may stop, a
//! crash included, the name holds the old file or the new, whole, never a
//! mixture (REQ-PDF-231; decisions 0140 and 0209).

use std::io::{self, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use atomos_syscall_process::replacement::{self, Attributes, Existing, Permissions};

/// The permission bits of a new file: a person's document, less their
/// umask.
const NEW_FILE: u32 = 0o666;

/// `bytes` in place of the file at `path`: with the permission bits of the
/// file there, or a new file's less the umask where there is none.
///
/// # Errors
///
/// What the kernel answered; the file at `path` stays as it was, unless
/// only the directory's sync after the name was given failed.
pub fn replace(path: &Path, bytes: &[u8]) -> Result<(), io::Error> {
    let attributes = match std::fs::metadata(path) {
        Ok(metadata) => Attributes {
            permissions: Permissions::Exactly(metadata.permissions().mode() & 0o7777),
            ..Attributes::masked(NEW_FILE)
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => Attributes::masked(NEW_FILE),
        Err(error) => return Err(error),
    };
    replacement::replace(path, attributes, Existing::Replaced, |mut file| {
        file.write_all(bytes)
    })
}
