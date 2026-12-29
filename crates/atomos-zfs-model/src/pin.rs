// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The one OpenZFS release atomos builds, links and ships (decision 0054,
//! Q-371): written once, here, and read by every side -- the build's
//! recipe (`atomos-modules`' `zfs`), which fetches and builds it; the
//! binding (`atomos-zfs`), generated from its headers and refusing at its
//! start a library or a module of another release; and the project's
//! sysroot, which build machines link against.

/// The release: the newest of the current stable series, 2.4, released on
/// 2026-12-03.
pub const VERSION: &str = "2.4.5";

/// Its release tarball's SHA-256, as its signed list of checksums names it.
pub const SHA256: &str = "d67b9492c4457e0825fe9265e5a5fd4d7563b0d0a75ca91e5bcf9674f1d3dfec";

/// Whether `said` -- what a library or a module of OpenZFS says its
/// release is, `zfs-2.4.5-1` from `zfs_version_userland()` or `2.4.5-1`
/// from `/sys/module/zfs/version` -- is of [`VERSION`]: the release,
/// then the end or a hyphen and the build's own suffix.
#[must_use]
pub fn holds(said: &str) -> bool {
    let release = said.strip_prefix("zfs-").unwrap_or(said);
    release
        .strip_prefix(VERSION)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('-'))
}

#[cfg(test)]
mod tests {
    use super::holds;

    /// Verifies: REQ-ZFS-5. Technique: equivalence partitioning and
    /// boundary values of a release's text. Oracle: specification (what
    /// `zfs_version_userland()` and the module's `version` say, OpenZFS
    /// 2.4.5's `zfs version`).
    #[test]
    fn only_the_pinned_release_holds_with_or_without_its_suffix() {
        for said in ["zfs-2.4.5-1", "2.4.5-1", "2.4.5", "zfs-2.4.5"] {
            assert!(holds(said), "{said}");
        }
        for said in [
            "zfs-2.4.50-1",
            "zfs-2.4.4-1",
            "2.3.9",
            "zfs-kmod-2.4.5-1",
            "",
            "zfs-",
        ] {
            assert!(!holds(said), "{said}");
        }
    }
}
