// SPDX-License-Identifier: Apache-2.0

//! The one place the driver gives a file or a directory it wrote its mode
//! (CONTRIBUTING.md §5d rule 36): a release's files, a signing request's
//! and its answer's, an adopted snapshot's directory, the files of the
//! tree the repository's move writes, and the mutants' work directory and
//! each directory in it as it is removed. Each caller says why its mode.

use std::path::Path;

/// `path` given `mode`, a link followed.
///
/// # Errors
///
/// What the kernel answered.
#[expect(
    clippy::disallowed_methods,
    reason = "the driver's own files and directories take the modes others read them by -- a \
              release's, a request's, a snapshot's, the move's tree's, the mutants' work's -- \
              each caller saying why"
)]
pub(crate) fn given(path: &Path, mode: u32) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}
