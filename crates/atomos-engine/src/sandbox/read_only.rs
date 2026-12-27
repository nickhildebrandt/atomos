// SPDX-License-Identifier: Apache-2.0

//! The places of the tree a run's programs see read-only
//! ([`atomos_modulekit::sandbox::Grant::read_only`]): named for the run by
//! the builder, bound read-only over themselves by the first process
//! before any program starts, and taken out of the tree after the last.
//! A place named here only ever narrows what a build may write.

use std::path::Path;

use super::{Error, OrUnavailable as _, place_making, recipe};

/// The places of the tree the programs see read-only, a line each, written
/// for every run: none for most.
const READ_ONLY: &str = "read-only";

/// `places`, written into the run's directory `work` for its first
/// process.
pub(super) fn named(work: &Path, places: &[String]) -> Result<(), std::io::Error> {
    std::fs::write(work.join(READ_ONLY), places.join("\n"))
}

/// The places [`named`] for this run, each bound read-only over
/// itself in the tree at `root` -- before any program starts, and by a
/// process whose mounts no program can change, since every program is
/// without `CAP_SYS_ADMIN` ([`super::withheld`]) -- so that a
/// write there is refused by the kernel and never reaches the upper layer.
/// A place the tree does not hold is made for it, and noted in `made`.
/// Answers them, relative to the root.
pub(super) fn bound(
    work: &Path,
    root: &Path,
    made: &mut Vec<String>,
) -> Result<Vec<String>, Error> {
    let named = std::fs::read_to_string(work.join(READ_ONLY))
        .or_unavailable("the places of the tree to see read-only could not be read")?;
    let mut bound = Vec::new();
    for named in named.lines() {
        let relative = named
            .strip_prefix('/')
            .filter(|relative| {
                relative
                    .split('/')
                    .all(|part| !["", ".", ".."].contains(&part))
            })
            .ok_or_else(|| Error::Unavailable {
                why: format!(
                    "{named:?} is no place of the tree to see read-only: an absolute path of \
                     names, none of them empty, `.` or `..`"
                ),
            })?;
        let at = place_making(root, relative, made)?;
        recipe::bound(
            &at,
            &at,
            atomos_syscall::mount::MountFlags::RDONLY
                | atomos_syscall::mount::MountFlags::NOSUID
                | atomos_syscall::mount::MountFlags::NODEV,
        )?;
        bound.push(relative.to_owned());
    }
    Ok(bound)
}

/// Each of `places`, bound by [`bound`] in the tree at `merged`, taken out
/// of it again.
pub(super) fn unbound(merged: &Path, places: &[String]) -> Result<(), Error> {
    for place in places {
        atomos_syscall::mount::unmount(
            merged.join(place),
            atomos_syscall::mount::UnmountFlags::DETACH
                | atomos_syscall::mount::UnmountFlags::NOFOLLOW,
        )
        .or_unavailable(format_args!(
            "/{place}, read-only, could not be taken out of the tree"
        ))?;
    }
    Ok(())
}
