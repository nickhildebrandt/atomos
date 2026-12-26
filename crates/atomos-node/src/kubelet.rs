// SPDX-License-Identifier: Apache-2.0

//! What the kubelet of a member of a site's cluster keeps of the machine for
//! what is not a pod (roadmap M5.1, decisions 0148 and 0152): the base's
//! floor of memory and the machine's tasks the workload's bound leaves,
//! reserved from the
//! pods (`system-reserved`), and the memory the pods are evicted to keep
//! free (`eviction-hard`) -- worked out from the machine's own memory and
//! the kernel's most tasks at every start of k3s, as `atomos-init` works out
//! the slices' (decision 0152), and written as a drop-in of k3s's
//! configuration that the kubelet reads.
//!
//! And the controllers the kubelet requires of the control groups above
//! the pods' group -- the root and the workload's slice -- enabled for them
//! ([`delegated`]): systemd enables the controllers it manages for a
//! slice, and not `hugetlb`, which the kubelet refuses to start without
//! where the kernel has it.
//!
//! The rule is decision 0152's, worked out by the one implementation of it
//! `atomos-init` lays the slices' bounds by (`atomos_init::layers::of`):
//! what is not the workload's -- the base's floor, the room kept, the
//! workload's swap and what the image's other slices keep -- is reserved
//! from the pods, so that what the kubelet
//! gives the pods and k3s together is what the slice they share holds. The
//! slice's own throttle and bound are what hold them: the kubelet bounds the
//! pods' group a twentieth above, as it counts its eviction threshold
//! apart, and that threshold is of the whole machine's free memory, which
//! the base's floor and the room keep high. The workload holds the tasks
//! `atomos-init` bounds its slice at, as many processes as half of its
//! throttle holds; and the kubelet keeps a twentieth of the memory free
//! by evicting pods, never less than its own 100 MiB. What k3s itself
//! takes, its control plane and etcd, is the same on every machine
//! (measurement 0136), and k3s's settings reserve it (`kube-reserved`), not
//! this. The kubelet sets the pods' group to what is left
//! (`enforce-node-allocatable=pods`).

use std::path::Path;

/// A mebibyte.
const MIB: u64 = 1 << 20;

/// The least memory the kubelet keeps free: its own default.
const LEAST_FREE: u64 = 100 * MIB;

/// The kubelet's own thresholds of the disks, said beside the memory's: a
/// threshold given replaces the kubelet's defaults, so each is said again.
const DISKS: &str =
    "nodefs.available<10%,nodefs.inodesFree<5%,imagefs.available<15%,imagefs.inodesFree<5%";

/// Where the kernel's control groups are.
pub const CGROUPS: &str = "/sys/fs/cgroup";

/// The workload's slice (decision 0152), whose control group holds k3s's
/// and the pods' group below it: the one the layers name (`atomos_config::layers::WORKLOAD`,
/// held to it by a test of the modules).
pub const SLICE: &str = "workload.slice";

/// The controllers the kubelet requires of its control group root, each
/// that the kernel has: Kubernetes's own list (`cgroup_manager_linux.go`,
/// `getSupportedUnifiedControllers`).
pub const CONTROLLERS: [&str; 5] = ["cpu", "cpuset", "hugetlb", "memory", "pids"];

/// The machine as the kernel says it at this start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Machine {
    /// Its memory, in bytes (`MemTotal`).
    pub memory: u64,
    /// The most tasks the kernel runs: the lesser of `kernel.pid_max` less
    /// one, as process 0 holds no task, and `kernel.threads-max` -- what
    /// systemd counts its root's tasks as.
    pub tasks: u64,
    /// What the image's slices beside the base and the workload keep of the
    /// memory, a whole percentage of it (`atomos_init::layers::kept`).
    pub kept: u8,
}

/// Why the machine could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file of the kernel's could not be read.
    #[error("reading {path}")]
    Read {
        /// Where.
        path: String,
        /// Why not.
        source: std::io::Error,
    },
    /// A control group's controllers could not be enabled.
    #[error("writing {path}")]
    Write {
        /// Where.
        path: String,
        /// Why not.
        source: std::io::Error,
    },
    /// What the image's other slices keep could not be read.
    #[error("what the image's slices beside the base and the workload keep")]
    Kept(#[source] atomos_init::layers::Unkept),
    /// A file of the kernel's says something else than it does.
    #[error("{path} says {said:?}, not {what}")]
    Unsaid {
        /// Where.
        path: String,
        /// What it said, its first line.
        said: String,
        /// What was looked for.
        what: &'static str,
    },
}

impl Machine {
    /// The machine whose kernel's files are under `kernel` (`/proc`), of
    /// the image under `image` (`/`).
    ///
    /// # Errors
    ///
    /// [`Error::Read`] where a file cannot be read, [`Error::Unsaid`] where
    /// one does not say what it says on Linux, [`Error::Kept`] where the
    /// image's slices do not say what they keep.
    pub fn read(kernel: &Path, image: &Path) -> Result<Self, Error> {
        let text = |name: &str| {
            let path = kernel.join(name);
            std::fs::read_to_string(&path)
                .map(|text| (path.display().to_string(), text))
                .map_err(|source| Error::Read {
                    path: path.display().to_string(),
                    source,
                })
        };
        let (path, meminfo) = text("meminfo")?;
        let memory = meminfo
            .lines()
            .find_map(|line| line.strip_prefix("MemTotal:"))
            .and_then(|rest| rest.trim().strip_suffix("kB"))
            .and_then(|kibibytes| kibibytes.trim().parse::<u64>().ok())
            .map(|kibibytes| kibibytes.saturating_mul(1024))
            .ok_or_else(|| Error::Unsaid {
                path,
                said: meminfo.lines().next().unwrap_or_default().to_owned(),
                what: "the machine's memory as `MemTotal: <n> kB`",
            })?;
        let number = |name: &str| {
            let (path, said) = text(name)?;
            said.trim().parse::<u64>().map_err(|_| Error::Unsaid {
                path,
                said: said.lines().next().unwrap_or_default().to_owned(),
                what: "a number",
            })
        };
        let tasks = number("sys/kernel/pid_max")?
            .saturating_sub(1)
            .min(number("sys/kernel/threads-max")?);
        let kept = atomos_init::layers::kept(image).map_err(Error::Kept)?;
        Ok(Self {
            memory,
            tasks,
            kept,
        })
    }
}

/// What the kubelet keeps of `machine` for what is not a pod.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reserved {
    /// The memory that is not the workload's, in bytes, less what the
    /// kubelet keeps free ([`Reserved::free`]), which the kubelet counts
    /// apart: the machine's less the bound `atomos-init` lays over the
    /// workload's slice (decision 0152 §5), so that the kubelet's whole
    /// reservation -- this, k3s's own and what it keeps free -- leaves the
    /// pods what the workload's slice holds beside k3s.
    pub memory: u64,
    /// The base's tasks: what the workload's bound leaves of the kernel's.
    pub tasks: u64,
    /// The memory the kubelet keeps free, in bytes, evicting pods below it.
    pub free: u64,
}

/// What the kubelet keeps of `machine` (decision 0152's rule).
#[must_use]
pub fn reserved(machine: Machine) -> Reserved {
    let free = (machine.memory / 20).max(LEAST_FREE);
    let laid = atomos_init::layers::of(machine.memory, machine.kept);
    Reserved {
        memory: machine
            .memory
            .saturating_sub(laid.most)
            .saturating_sub(free),
        tasks: machine.tasks.saturating_sub(laid.tasks),
        free,
    }
}

impl Reserved {
    /// As k3s reads it: a drop-in of its configuration that adds to the
    /// kubelet's arguments.
    #[must_use]
    pub fn drop_in(&self) -> String {
        format!(
            "# Written by atomos-node: what the kubelet keeps of this machine for its base\n\
             # (decision 0152), from its memory and its tasks at this start.\n\
             kubelet-arg+:\n\
             \x20 - system-reserved=memory={},pid={}\n\
             \x20 - eviction-hard=memory.available<{},{DISKS}\n",
            self.memory, self.tasks, self.free
        )
    }
}

/// The controllers of [`CONTROLLERS`] the kernel has, by the root's
/// `cgroup.controllers` under `cgroups` ([`CGROUPS`]), enabled for the
/// children of the root and of the workload's slice -- so that the
/// workload's slice and k3s's group in it have each -- and named.
///
/// # Errors
///
/// [`Error::Read`] where the root's controllers cannot be read,
/// [`Error::Write`] where they cannot be enabled: the slice is not there,
/// or the kernel refuses one.
pub fn delegated(cgroups: &Path) -> Result<Vec<&'static str>, Error> {
    let path = cgroups.join("cgroup.controllers");
    let has = std::fs::read_to_string(&path).map_err(|source| Error::Read {
        path: path.display().to_string(),
        source,
    })?;
    let enabled: Vec<&'static str> = CONTROLLERS
        .into_iter()
        .filter(|controller| has.split_whitespace().any(|one| one == *controller))
        .collect();
    let line = enabled
        .iter()
        .map(|controller| format!("+{controller}"))
        .collect::<Vec<_>>()
        .join(" ");
    for group in [cgroups.to_path_buf(), cgroups.join(SLICE)] {
        let path = group.join("cgroup.subtree_control");
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .and_then(|mut file| std::io::Write::write_all(&mut file, line.as_bytes()))
            .map_err(|source| Error::Write {
                path: path.display().to_string(),
                source,
            })?;
    }
    Ok(enabled)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{MIB, Machine, SLICE, delegated, reserved};

    const GIB: u64 = 1 << 30;

    /// A root of control groups under a directory of the test's own, its
    /// kernel having `has`, and the workload's slice in it.
    fn cgroups(has: &str) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::create_dir(directory.path().join(SLICE)).expect("made");
        for name in [
            "cgroup.subtree_control".to_owned(),
            format!("{SLICE}/cgroup.subtree_control"),
        ] {
            std::fs::write(directory.path().join(name), "").expect("written");
        }
        std::fs::write(directory.path().join("cgroup.controllers"), has).expect("written");
        directory
    }

    #[test]
    fn the_kubelet_s_controllers_the_kernel_has_are_enabled_down_to_the_pods_slice() {
        // The kernel of a member: hugetlb there, which systemd leaves off.
        let root = cgroups("cpuset cpu io memory hugetlb pids rdma misc\n");
        assert_eq!(
            delegated(root.path()).expect("enabled"),
            ["cpu", "cpuset", "hugetlb", "memory", "pids"]
        );
        for group in ["", SLICE] {
            assert_eq!(
                std::fs::read_to_string(root.path().join(group).join("cgroup.subtree_control"))
                    .expect("read"),
                "+cpu +cpuset +hugetlb +memory +pids"
            );
        }
        // A kernel without hugetlb: only what it has, so the kubelet asks
        // for no more.
        let root = cgroups("cpu memory pids");
        assert_eq!(
            delegated(root.path()).expect("enabled"),
            ["cpu", "memory", "pids"]
        );
    }

    #[test]
    fn controllers_that_cannot_be_read_or_enabled_are_said_with_their_file() {
        let nothing = tempfile::tempdir().expect("a directory");
        let refused = delegated(nothing.path()).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            format!(
                "reading {}",
                nothing.path().join("cgroup.controllers").display()
            )
        );
        // No workload's slice: its controllers are not enabled.
        let root = cgroups("cpu memory");
        std::fs::remove_file(root.path().join(SLICE).join("cgroup.subtree_control"))
            .expect("removed");
        let refused = delegated(root.path()).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            format!(
                "writing {}",
                root.path()
                    .join(SLICE)
                    .join("cgroup.subtree_control")
                    .display()
            )
        );
    }

    /// A kernel's files under a directory of the test's own.
    fn kernel(meminfo: &str, pid_max: &str, threads_max: &str) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(directory.path().join("sys/kernel")).expect("made");
        for (name, text) in [
            ("meminfo", meminfo),
            ("sys/kernel/pid_max", pid_max),
            ("sys/kernel/threads-max", threads_max),
        ] {
            std::fs::write(directory.path().join(name), text).expect("written");
        }
        directory
    }

    #[test]
    fn the_machine_is_its_memory_and_the_lesser_of_the_kernel_s_two_task_limits() {
        let read = kernel(
            "MemTotal:        4028876 kB\nMemFree:          123 kB\n",
            "4194304\n",
            "31337\n",
        );
        assert_eq!(
            Machine::read(read.path(), read.path()).expect("read"),
            Machine {
                memory: 4_028_876 * 1024,
                tasks: 31_337,
                kept: 0,
            }
        );
        let fewer = kernel("MemTotal: 1024 kB\n", "32768\n", "4194304\n");
        assert_eq!(
            Machine::read(fewer.path(), fewer.path())
                .expect("read")
                .tasks,
            32_767
        );
    }

    #[test]
    fn a_kernel_that_says_something_else_is_said_with_its_file() {
        for (meminfo, pid_max, threads_max, expected) in [
            (
                "MemFree: 1 kB\n",
                "1\n",
                "1\n",
                "meminfo says \"MemFree: 1 kB\"",
            ),
            ("MemTotal: 1 MB\n", "1\n", "1\n", "the machine's memory"),
            (
                "MemTotal: 1 kB\n",
                "many\n",
                "1\n",
                "pid_max says \"many\", not a number",
            ),
            (
                "MemTotal: 1 kB\n",
                "1\n",
                "",
                "threads-max says \"\", not a number",
            ),
        ] {
            let read = kernel(meminfo, pid_max, threads_max);
            let said = Machine::read(read.path(), read.path())
                .expect_err("refused")
                .to_string();
            assert!(said.contains(expected), "{said}");
        }
        let empty = tempfile::tempdir().expect("a directory");
        let said = atomos_error::said(
            &Machine::read(empty.path(), empty.path()).expect_err("nothing there"),
        );
        assert!(said.starts_with("reading "), "{said}");
        assert!(said.contains("meminfo"), "{said}");
    }

    #[test]
    fn the_kubelet_keeps_what_is_not_the_workload_s_in_memory_and_tasks_and_a_twentieth_free() {
        let kept = reserved(Machine {
            memory: 16 * GIB,
            tasks: 4_194_304,
            kept: 0,
        });
        // The base's floor, 1 GiB; the room kept, a twentieth or 1 GiB,
        // and the workload's swap, an eighth: what the workload's slice is
        // bounded at is left, with what the kubelet keeps free counted
        // apart.
        let laid = atomos_init::layers::of(16 * GIB, 0);
        assert_eq!(laid.most, 16 * GIB - GIB - GIB - 2 * GIB);
        assert_eq!(kept.memory + kept.free, 4 * GIB);
        // The workload's tasks, as many processes as half of its throttle
        // holds, are the pods'; the rest of the kernel's the base's.
        assert_eq!(laid.tasks, 20_971);
        assert_eq!(kept.tasks, 4_194_304 - 20_971);
        assert_eq!(kept.free, 16 * GIB / 20);
        // A small machine keeps the kubelet's own least free.
        assert_eq!(
            reserved(Machine {
                memory: GIB,
                tasks: 100,
                kept: 0,
            })
            .free,
            100 * MIB
        );
        assert_eq!(
            kept.drop_in(),
            "# Written by atomos-node: what the kubelet keeps of this machine for its base\n\
             # (decision 0152), from its memory and its tasks at this start.\n\
             kubelet-arg+:\n  - system-reserved=memory=3435973837,pid=4173333\n  - \
             eviction-hard=memory.available<858993459,nodefs.available<10%,\
             nodefs.inodesFree<5%,imagefs.available<15%,imagefs.inodesFree<5%\n"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn what_is_kept_never_takes_the_machine_whole(
            memory in 0_u64..(1 << 44),
            tasks in 0_u64..(1 << 23),
            share in 0_u8..=100,
        ) {
            let kept = reserved(Machine { memory, tasks, kept: share });
            // What the pods and k3s may hold is the workload's, and no
            // more.
            let most = atomos_init::layers::of(memory, share).most;
            prop_assert!(memory.saturating_sub(kept.memory).saturating_sub(kept.free) <= most);
            prop_assert!(kept.memory + kept.free >= memory - most);
            prop_assert!(kept.memory <= memory);
            prop_assert!(kept.tasks <= tasks);
            // What the pods are given beyond the reservation is the
            // workload's bound and no more.
            prop_assert!(
                tasks.saturating_sub(kept.tasks) <= atomos_init::layers::of(memory, share).tasks
            );
            prop_assert!(kept.tasks + atomos_init::layers::of(memory, share).tasks >= tasks);
            prop_assert!(kept.free >= 100 * MIB);
        }
    }
}
