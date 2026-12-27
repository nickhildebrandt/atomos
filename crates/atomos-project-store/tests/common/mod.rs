// SPDX-License-Identifier: Apache-2.0

//! What the snapshot's and the checkout's tests share: a project's
//! directory laid from a list of things, and a version taken of it whole.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use atomos_project_store::object::Objects;
use atomos_project_store::snapshot::{Reading, Selection};
use atomos_statement::Digest;

/// One thing in a project's directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Thing {
    /// A file, with its bytes, executable or not.
    File(Vec<u8>, bool),
    /// A directory, empty unless something is laid below it.
    Directory,
    /// A link, with its target.
    Link(String),
}

/// A directory of the test's own (§5d rule 31).
///
/// # Panics
///
/// Where none can be made.
#[must_use]
pub(crate) fn directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("store")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory")
}

/// The places beside an `atomos.project.yaml` no version holds, as the
/// command line names them.
#[must_use]
pub(crate) fn withheld() -> Vec<String> {
    [
        "atomos.project.store",
        "atomos.project.register",
        "atomos.project.brake",
        "atomos.project.vault",
        "atomos.project.keys",
    ]
    .map(str::to_owned)
    .into()
}

/// `things` laid in `root`, in the order given, each directory above one
/// made where it is not there.
///
/// # Panics
///
/// Where the file system refuses.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
pub(crate) fn lay(root: &Path, things: &[(&str, Thing)]) {
    for (path, thing) in things {
        let place = root.join(path);
        if let Some(parent) = place.parent() {
            std::fs::create_dir_all(parent).expect("the directories above");
        }
        match thing {
            Thing::File(bytes, executable) => {
                std::fs::write(&place, bytes).expect("a file");
                let mode = if *executable { 0o755 } else { 0o644 };
                std::fs::set_permissions(&place, std::fs::Permissions::from_mode(mode))
                    .expect("its mode");
            }
            Thing::Directory => std::fs::create_dir_all(&place).expect("a directory"),
            Thing::Link(target) => std::os::unix::fs::symlink(target, &place).expect("a link"),
        }
    }
}

/// The selection of the whole of `root`'s directory as one tree with its
/// dot files, but the withheld places.
#[must_use]
pub(crate) fn everything() -> Selection {
    let mut selection = Selection::new(withheld());
    selection.add("", ".", Reading::Tree { dot_files: true });
    selection
}

/// The version `selection` takes of `root`, written into the replica
/// `replica`: its tree's name.
///
/// # Panics
///
/// Where the version cannot be taken.
pub(crate) fn version(root: &Path, replica: &Path, selection: &Selection) -> Digest {
    let objects = Objects::open(replica).expect("the replica's objects");
    selection
        .survey(root)
        .unwrap_or_else(|error| panic!("surveyed: {}", atomos_error::said(&error)))
        .write(&objects)
        .unwrap_or_else(|error| panic!("written: {}", atomos_error::said(&error)))
}
