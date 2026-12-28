// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The control group of the process, as `/proc/self/cgroup` names it on
//! the unified hierarchy (`cgroups(7)`, the line `0::`): where its
//! `memory.pressure` is, below the groups' root.

use std::path::{Component, Path, PathBuf};

use super::Error;

/// The file, as an error names it.
const FILE: &str = "/proc/self/cgroup";

/// The group, relative to the groups' root, empty for the root itself.
///
/// # Errors
///
/// [`Error::Malformed`] where the file has no line `0::`, or names no path
/// of the root's, or one that leaves it.
pub fn read(written: &[u8]) -> Result<PathBuf, Error> {
    let malformed = |why| Error::Malformed { file: FILE, why };
    let line = written
        .split(|byte| *byte == b'\n')
        .find_map(|line| line.strip_prefix(b"0::"))
        .ok_or_else(|| malformed("it has no group of the unified hierarchy"))?;
    let named = std::str::from_utf8(line)
        .ok()
        .and_then(|named| Path::new(named).strip_prefix("/").ok())
        .ok_or_else(|| malformed("the group is no path from the root"))?;
    named
        .components()
        .all(|component| matches!(component, Component::Normal(_)))
        .then(|| named.to_path_buf())
        .ok_or_else(|| malformed("the group's path leaves the root"))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{Error, read};

    #[test]
    fn the_group_is_the_unified_hierarchy_s_below_the_root() {
        assert_eq!(
            read(b"0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service\n"),
            Ok(PathBuf::from(
                "user.slice/user-1000.slice/user@1000.service/app.slice/x.service"
            ))
        );
        assert_eq!(read(b"0::/\n"), Ok(PathBuf::new()));
    }

    #[test]
    fn a_file_without_a_group_below_the_root_is_refused_with_why() {
        for (written, why) in [
            (
                &b"1:name=systemd:/x\n"[..],
                "it has no group of the unified hierarchy",
            ),
            (b"0::a\n", "the group is no path from the root"),
            (b"0::/\xff\n", "the group is no path from the root"),
            (b"0::/a/../b\n", "the group's path leaves the root"),
        ] {
            assert_eq!(
                read(written),
                Err(Error::Malformed {
                    file: "/proc/self/cgroup",
                    why
                }),
                "{written:?}"
            );
        }
    }
}
