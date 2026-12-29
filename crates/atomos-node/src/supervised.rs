// SPDX-License-Identifier: Apache-2.0

//! k3s's own control group, whose controllers are enabled for its children
//! before k3s starts (roadmap M11.22, measurement 0408).
//!
//! k3s's unit delegates its group (`Delegate=`) and runs k3s in the
//! subgroup `supervisor` (`DelegateSubgroup=`), the pods beside it. systemd
//! enables in the unit's group the controllers it delegates to it, and none
//! for its children: the subgroup has no `memory.peak` of its own until the
//! kubelet enables the controllers, by which time k3s has taken its memory
//! in the unit's group -- the claim `k3s:memory`, which reads the
//! subgroup's peak, would miss it. Measured without this (2026-12-27, a
//! one-server member): the kubelet's container manager turned the
//! controllers on about 10 s after each start of k3s, and `supervisor`'s
//! peak was then 73.2 MB of the unit's 559.7 MB at boot and 40.1 MB of
//! 348.5 MB after a restart; with it, 531.9 MB of 533.7 MB. So `atomos-node cluster-join`, which
//! runs before k3s in the unit's own control process subgroup, enables
//! for the group's children every controller the group has: a write in the
//! unit's own delegated group, which systemd's delegation leaves to the
//! unit, and none in a group of systemd's. The kubelet enables the same
//! ones again for the pods' group, which changes nothing.

use std::path::Path;

use crate::kubelet::Error;

/// Where the kernel's control groups are.
pub const CGROUPS: &str = "/sys/fs/cgroup";

/// k3s's control group, below the root of control groups: its unit in the
/// workload's slice (`atomos_config::project::PODS_ROOT`, held to it by a
/// test of the modules).
pub const GROUP: &str = "workload.slice/k3s.service";

/// Every controller k3s's group has, by its `cgroup.controllers` under
/// `cgroups` ([`CGROUPS`]), enabled for its children, and
/// named.
///
/// # Errors
///
/// [`Error::Read`] where the group's controllers cannot be read -- it is
/// not there -- and [`Error::Write`] where they cannot be enabled: the
/// kernel refuses one, as it does where a process is in the group itself.
pub fn enabled(cgroups: &Path) -> Result<Vec<String>, Error> {
    let group = cgroups.join(GROUP);
    let path = group.join("cgroup.controllers");
    let has = std::fs::read_to_string(&path).map_err(|source| Error::Read {
        path: path.display().to_string(),
        source,
    })?;
    let controllers: Vec<String> = has.split_whitespace().map(str::to_owned).collect();
    let line = controllers
        .iter()
        .map(|controller| format!("+{controller}"))
        .collect::<Vec<_>>()
        .join(" ");
    let path = group.join("cgroup.subtree_control");
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .and_then(|mut file| std::io::Write::write_all(&mut file, line.as_bytes()))
        .map_err(|source| Error::Write {
            path: path.display().to_string(),
            source,
        })?;
    Ok(controllers)
}

#[cfg(test)]
mod tests {
    use super::{GROUP, enabled};
    use crate::kubelet::Error;

    /// A root of control groups of the test's own, k3s's group in it
    /// having `has`.
    fn group(has: Option<&str>) -> atomos_syscall_process::temporary::TemporaryDirectory {
        let root = atomos_testkit::directory!();
        let group = root.path().join(GROUP);
        std::fs::create_dir_all(&group).expect("made");
        std::fs::write(group.join("cgroup.subtree_control"), "").expect("written");
        if let Some(has) = has {
            std::fs::write(group.join("cgroup.controllers"), has).expect("written");
        }
        root
    }

    /// Every controller the group has, enabled for its children in one
    /// write, as the kernel reads `cgroup.subtree_control`; and named.
    ///
    /// Technique: known answers. Oracle: the kernel's cgroup v2
    /// documentation, "Enabling and Disabling".
    #[test]
    fn every_controller_of_k3s_s_group_is_enabled_for_its_children() {
        let root = group(Some("cpuset cpu memory pids\n"));
        assert_eq!(
            enabled(root.path()).expect("enabled"),
            ["cpuset", "cpu", "memory", "pids"]
        );
        assert_eq!(
            std::fs::read_to_string(root.path().join(GROUP).join("cgroup.subtree_control"))
                .expect("written"),
            "+cpuset +cpu +memory +pids"
        );
    }

    /// A group that is not there, or whose controllers cannot be enabled,
    /// is said by its path.
    ///
    /// Technique: error guessing.
    #[test]
    fn a_group_that_is_not_there_or_refuses_is_said() {
        let absent = group(None);
        assert!(matches!(
            enabled(absent.path()),
            Err(Error::Read { path, .. }) if path.ends_with("k3s.service/cgroup.controllers")
        ));
        let refusing = group(Some("memory\n"));
        std::fs::remove_file(refusing.path().join(GROUP).join("cgroup.subtree_control"))
            .expect("removed");
        assert!(matches!(
            enabled(refusing.path()),
            Err(Error::Write { path, .. }) if path.ends_with("k3s.service/cgroup.subtree_control")
        ));
    }
}
