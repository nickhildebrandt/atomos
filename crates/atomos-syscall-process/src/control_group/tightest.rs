// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! The room of a process's groups: of the groups that bind it, the one
//! that lets it take the least more -- its bound less what it holds that
//! the kernel cannot take back at once ([`Group::memory_left_under`]) --,
//! the one rule of it in atomos (coretech-r10: a group's room is its
//! `memory.max` less what it holds, "one function on the same reader, taken
//! as the tightest group along the path"). `atomos test`'s plan and the engine's build room read
//! it by `atomos_hardware::free`, the CI's driver, which links no
//! atomos-hardware (decision 0200), by [`tightest_of`] over the groups it
//! read at a run's start.

use std::path::Path;

use super::{Error, Group, bounded, listed_group};

/// The bounded group that lets a process take the least more: of the group
/// a process's list of groups names and every group above it, the one
/// whose bound less what it holds is the least.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tightest {
    /// The group, beneath the hierarchy's mount.
    pub group: Group,
    /// Its bound, `memory.max`, in bytes.
    pub bound: u64,
    /// What its processes may take more, in bytes: its bound less what it
    /// holds that the kernel cannot take back at once
    /// ([`Group::memory_held`]), nought at the least.
    pub left: u64,
}

/// Of `groups`, each a bounded group with its bound, the one that lets its
/// processes take the least more ([`Group::memory_left_under`]); the
/// nearer of two that leave the same, as they come. None where there is
/// none.
///
/// # Errors
///
/// Those of [`Group::memory_held`]: a group that holds what cannot be
/// read is never taken for one that holds nothing.
pub fn tightest_of(
    groups: impl IntoIterator<Item = (Group, u64)>,
) -> Result<Option<Tightest>, Error> {
    let mut least: Option<Tightest> = None;
    for (group, bound) in groups {
        let left = group.memory_left_under(bound)?;
        if least.as_ref().is_none_or(|least| left < least.left) {
            least = Some(Tightest { group, bound, left });
        }
    }
    Ok(least)
}

/// The [`Tightest`] group of the hierarchy mounted at `mount` for a
/// process whose list of groups (`/proc/<pid>/cgroup`) says `listed`: the
/// group its line of the unified hierarchy names and every one above it
/// that is bounded ([`bounded`]). None where none binds: no line of the
/// unified hierarchy (cgroup v1 alone), a group the file system does not
/// show (a process in a container without cgroupfs), a group outside the
/// process's control-group namespace (its path climbs, `..`), or no bound
/// along the path.
///
/// # Errors
///
/// Where a group on the path that is shown says no list of controllers,
/// or one handed the memory controller no bound or no use the kernel
/// writes, or a bounded group's `memory.stat` says none of what the kernel
/// takes back: a bound that is there and cannot be read is never taken
/// for none.
pub fn tightest(mount: &Path, listed: &str) -> Result<Option<Tightest>, Error> {
    let Some(group) = listed_group(listed) else {
        return Ok(None);
    };
    if !mount.join(group.trim_start_matches('/')).is_dir() {
        return Ok(None);
    }
    match bounded(mount, group) {
        Ok(bounded) => tightest_of(bounded),
        // A group outside the process's control-group namespace, which no
        // file beneath the mount is of.
        Err(Error::Climbs { .. }) => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    //! The rule held to cgroup-v2.rst's "memory.max" by partition, and to
    //! [`Group::memory_left`] by property.

    use std::path::Path;

    use proptest::prelude::*;

    use super::{Group, Tightest, tightest, tightest_of};

    /// `group` beneath `mount` handed the memory controller, every group
    /// from the mount down to it too, bound at `max` and holding `current`
    /// with `cached` of page cache it could give back.
    fn laid(mount: &Path, group: &str, max: &str, current: u64, cached: u64) {
        let path = mount.join(group);
        std::fs::create_dir_all(&path).expect("made");
        for each in path.ancestors().take_while(|each| each.starts_with(mount)) {
            std::fs::write(each.join("cgroup.controllers"), "cpu memory pids\n").expect("written");
        }
        std::fs::write(path.join("memory.max"), format!("{max}\n")).expect("written");
        std::fs::write(path.join("memory.current"), format!("{current}\n")).expect("written");
        std::fs::write(
            path.join("memory.stat"),
            format!("anon 0\nactive_file {cached}\ninactive_file 0\nslab_reclaimable 0\n"),
        )
        .expect("written");
    }

    /// Verifies: REQ-SYSCALL-7. Technique: partition (the group's own bound
    /// the tightest, an ancestor's, none along the path, a path that
    /// climbs, a group not shown, no line of the unified hierarchy).
    /// Oracle: specification (cgroup-v2.rst, "memory.max": a group's
    /// processes are held to every bound above them).
    #[test]
    fn the_tightest_group_is_named_with_its_bound_and_what_it_leaves() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let mount = at.path();
        laid(mount, "user.slice/session.scope", "4096", 1024, 0);
        laid(mount, "user.slice", "8192", 7168, 1024);
        let own = "0::/user.slice/session.scope\n";
        assert_eq!(
            tightest(mount, own).expect("read"),
            Some(Tightest {
                group: Group::at(mount.join("user.slice")),
                bound: 8192,
                left: 2048,
            }),
            "the slice above leaves less than the scope's own bound, its cache given back"
        );
        std::fs::write(mount.join("user.slice/memory.current"), "0\n").expect("written");
        assert_eq!(
            tightest(mount, own)
                .expect("read")
                .map(|tightest| (tightest.group, tightest.left)),
            Some((Group::at(mount.join("user.slice/session.scope")), 3072))
        );
        for unbound in [
            "",
            "1:name=systemd:/user.slice\n",
            "0::/../elsewhere\n",
            "0::/user.slice/../user.slice\n",
            "0::/user.slice/./x\n",
            "0::/absent\n",
        ] {
            assert_eq!(tightest(mount, unbound).expect("read"), None, "{unbound:?}");
        }
        std::fs::write(mount.join("user.slice/memory.max"), "max\n").expect("written");
        std::fs::write(mount.join("user.slice/session.scope/memory.max"), "max\n")
            .expect("written");
        assert_eq!(
            tightest(mount, own).expect("read"),
            None,
            "no bound along the path"
        );
    }

    /// Verifies: REQ-SYSCALL-7. Technique: partition (none; a bounded group
    /// whose use cannot be read; a group on the path whose controllers
    /// cannot be read). Oracle: specification -- what cannot be read is
    /// never taken for a group that holds nothing or binds nothing.
    #[test]
    fn of_no_group_none_binds_and_what_cannot_be_read_is_refused() {
        assert_eq!(tightest_of([]).expect("nothing read"), None);
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let group = Group::at(at.path().join("gone"));
        assert!(tightest_of([(group, 4096)]).is_err());
        std::fs::create_dir(at.path().join("bare")).expect("made");
        assert!(matches!(
            tightest(at.path(), "0::/bare\n"),
            Err(super::Error::Io { .. })
        ));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-SYSCALL-7. Technique: property. Oracle:
        /// differential ([`Group::memory_left`], the one reader of what a
        /// group has left) and relation (the least of them).
        ///
        /// Whatever two groups' bounds, use and cache, the tightest leaves
        /// what the one reader says the group leaves, and no group leaves
        /// less.
        #[test]
        fn the_tightest_leaves_what_its_group_has_left_and_none_leaves_less(
            bounds in [any::<u64>(), any::<u64>()],
            using in [any::<u64>(), any::<u64>()],
            cached in [0..=u64::MAX / 2, 0..=u64::MAX / 2],
        ) {
            let at = tempfile::tempdir().expect("a directory of the test's own");
            let groups: Vec<(Group, u64)> = ["a", "a/b"]
                .iter()
                .zip(bounds.iter().zip(using.iter().zip(cached.iter())))
                .map(|(name, (bound, (using, cached)))| {
                    laid(at.path(), name, &bound.to_string(), *using, *cached);
                    (Group::at(at.path().join(name)), *bound)
                })
                .collect();
            let lefts: Vec<u64> = groups
                .iter()
                .map(|(group, _)| group.memory_left().expect("read").expect("bounded"))
                .collect();
            let found = tightest_of(groups).expect("read").expect("bounded");
            prop_assert_eq!(found.left, found.group.memory_left().expect("read").expect("bounded"));
            prop_assert!(lefts.iter().all(|left| *left >= found.left));
        }
    }
}
