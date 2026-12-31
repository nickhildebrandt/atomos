// SPDX-License-Identifier: Apache-2.0

//! What the kubelet of a member of a site's cluster keeps of the machine for
//! what is not a pod (roadmap M5.1, decisions 0148 and 0152): the base's
//! floor of memory and the machine's tasks the workload's bound leaves,
//! reserved from the
//! pods (`system-reserved`), the memory the pods are evicted to keep
//! free (`eviction-hard`), and the most tasks one pod may hold
//! (`pod-max-pids`, the configuration's `podPidsLimit`) and the most pods
//! it runs (`max-pods`, `maxPods`) -- worked out from
//! the machine's own memory and the kernel's most tasks at every start of
//! k3s, as the layers' generator works out the slices' (decision 0152), and
//! written as a drop-in of k3s's configuration that the kubelet reads.
//!
//! It writes no control group: the controllers the kubelet requires of its
//! root are delegated to k3s's unit by name, so that systemd, the one writer
//! of the groups it made, enables them
//! (`atomos_config::project::DELEGATED_CONTROLLERS`, roadmap M5.180).
//!
//! The rule is decision 0152's, worked out by the one implementation of it
//! the layers' generator lays the slices' bounds by
//! (`atomos_layer_memory::of`): what is not the workload's -- the greater
//! of the base's floor, the room kept and what the image's other slices
//! keep together and what the machine holds of its own, and the workload's
//! swap -- is reserved from the pods, so that what the kubelet
//! gives the pods and k3s together is what the slice they share holds. The
//! slice's own throttle and bound are what hold them: the kubelet bounds the
//! pods' group a twentieth above, as it counts its eviction threshold
//! apart, and that threshold is of the whole machine's free memory, which
//! the base's floor and the room keep high. The workload holds the tasks
//! the generator bounds its slice at, as many processes as half of its
//! throttle holds; and the kubelet keeps a twentieth of the memory free
//! by evicting pods, never less than its own 100 MiB. What k3s itself
//! takes of the memory, its control plane and etcd, is the same on every
//! machine (measurement 0136), and k3s's settings reserve it
//! (`kube-reserved`'s `memory`), not this; the kubelet adds the `pid` this
//! writes to it, as it adds every key of a repeated reservation. The
//! kubelet sets the pods' group to what is left
//! (`enforce-node-allocatable=pods`).
//!
//! The tasks are divided the same way, so that no pod can take another's
//! or k3s's ([`Reserved::pod`]). The kubelet bounds the pods' group at what
//! its capacity -- the kernel's most tasks, as it reads them -- leaves
//! once it keeps `system-reserved` and `kube-reserved`: the base's tasks,
//! and k3s's own, a share of the workload's bound ([`K3S_PARTS`]). As the
//! base's are the kernel's less the workload's bound, the pods' group holds
//! the workload's bound less k3s's own, and k3s keeps its own beside them
//! in the slice they share, however many tasks the pods hold -- and no more
//! than half of the memory the kubelet leaves the pods holds of a fork
//! bomb's processes ([`atomos_layer_memory::PROCESS_COST`]), the rest kept
//! beside k3s's own ([`Reserved::kube`]): on the smallest member k3s's own
//! memory leaves the pods so little that the workload's tasks would outlast
//! it, and a bomb would meet the kernel's killer in the pods' group before
//! its bound. What k3s
//! holds grows with the pods it runs, a shim of containerd's for each in
//! its own group, so the kubelet runs no more pods than k3s's own carries
//! ([`Reserved::most_pods`]): a voter is never lost to its own pods. Each
//! pod is bounded at a quarter of what the pods' group holds
//! ([`POD_PARTS`]): a pod that reaches its bound -- a fork bomb, a program
//! that starts threads without end -- is refused a further one by the
//! kernel, and two such pods at once leave the others half of the slice.

use std::path::Path;

/// k3s keeps one part in this many of the workload's bound of tasks for
/// itself, beside its pods (`kube-reserved`'s `pid`): its one process --
/// the API server, the scheduler, the controllers, etcd and the kubelet --
/// with every thread the Go runtime starts for it, containerd's, and a
/// shim of containerd's for each pod it runs, which run in k3s's own group,
/// not the pod's (measurement 0488). A share, not a count: what k3s holds
/// grows with the pods it runs, and the pods a machine runs with its
/// memory, as the bound does. The pods' group holds the rest, so that a
/// pod's bound never leaves k3s short of a thread: the Go runtime ends a
/// program that cannot start one.
pub const K3S_PARTS: u64 = 8;

/// A pod is bounded at one part in this many of the tasks the pods' group
/// holds: two pods at their bounds at once leave the others half of it,
/// and a database's pod of 100 connections, some 150 tasks, holds well
/// below its bound on the smallest member (the coordinator, 2026-12-28).
pub const POD_PARTS: u64 = 4;

/// What k3s holds of its tasks running no pod, at its most: its own
/// process and containerd's, 21 and 27 at their peak on the smallest member
/// with either of the kubelet's drivers of groups (measurement 0488).
pub const K3S_ALONE: u64 = 27;

/// What k3s holds more for each pod it runs, at its most: the pod's shim of
/// containerd's, in k3s's group, 10 when it is idle, and k3s's own threads
/// that grow with the pods -- 91 at the peak with five pods, so 13 a pod
/// above [`K3S_ALONE`] (measurement 0488).
pub const K3S_PER_POD: u64 = 13;

/// The most pods the kubelet runs on any member: its own default
/// (`maxPods`), which a member whose k3s's own carries more keeps.
pub const MOST_PODS: u64 = 110;

/// k3s's settings (`atomos-modules`' `k3s::settings`), under the image's
/// root, whose `kube-reserved`'s `memory` is what k3s keeps of the memory
/// for itself.
const SETTINGS: &str = "etc/rancher/k3s/config.yaml";

/// The line of [`SETTINGS`] that says what k3s keeps of the memory, before
/// its number of bytes.
const KUBE_RESERVED_MEMORY: &str = "- kube-reserved=memory=";

/// The kubelet's own thresholds of the disks, said beside the memory's: a
/// threshold given replaces the kubelet's defaults, so each is said again.
const DISKS: &str =
    "nodefs.available<10%,nodefs.inodesFree<5%,imagefs.available<15%,imagefs.inodesFree<5%";

/// The machine as the kernel says it at this start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Machine {
    /// Its memory, in bytes: `MemTotal`, as `sysinfo(2)` counts it.
    pub memory: u64,
    /// The most tasks the kernel runs, as the kubelet counts its capacity
    /// of them: the lesser of `kernel.pid_max` and `kernel.threads-max`
    /// (`pidlimit.Stats`, Kubernetes' `pkg/kubelet/stats/pidlimit`), from
    /// which it takes what it keeps to bound the pods' group.
    pub tasks: u64,
    /// What the image's slices beside the base and the workload keep of the
    /// memory, a whole percentage of it (`atomos_layer_memory::kept`).
    pub kept: u8,
    /// What the machine holds of its own within its memory, in bytes, as
    /// the image carries it (`atomos_layer_memory::own`, reckoned by
    /// `atomos_layer_memory::Own::within`).
    pub own: u64,
    /// What k3s keeps of the memory for itself, in bytes, as its settings
    /// say it (`kube-reserved`'s `memory`, `SETTINGS`); none where they
    /// say none or are not there.
    pub k3s: u64,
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
    /// A control group's controllers could not be enabled
    /// ([`crate::supervised::enabled`]).
    #[error("writing {path}")]
    Write {
        /// Where.
        path: String,
        /// Why not.
        source: std::io::Error,
    },
    /// What the image's other slices keep could not be read.
    #[error("what the image's slices beside the base and the workload keep")]
    Kept(#[source] atomos_layer_memory::Unkept),
    /// What the machine holds of its own could not be read.
    #[error("what the machine holds of its own")]
    Own(#[source] atomos_layer_memory::Disowned),
    /// The kernel did not say how much memory the machine has.
    #[error("the memory the machine has is not known")]
    Memory(#[source] atomos_syscall_process::Errno),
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
    /// the image under `image` (`/`), whose `memory` is what the kernel
    /// counts in bytes or why it did not say
    /// (`atomos_syscall::system::total_memory`, the one reader of it).
    ///
    /// # Errors
    ///
    /// [`Error::Memory`] where the memory is not known, [`Error::Read`]
    /// where a file cannot be read, [`Error::Unsaid`] where one does not say
    /// what it says on Linux, [`Error::Kept`] where the image's slices do
    /// not say what they keep, [`Error::Own`] where the image does not say
    /// what the machine holds of its own; and [`Error::Read`] or
    /// [`Error::Unsaid`] where k3s's settings cannot be read or do not say a
    /// number of what k3s keeps.
    pub fn read(
        kernel: &Path,
        image: &Path,
        memory: Result<u64, atomos_syscall_process::Errno>,
    ) -> Result<Self, Error> {
        let memory = memory.map_err(Error::Memory)?;
        let text = |name: &str| {
            let path = kernel.join(name);
            std::fs::read_to_string(&path)
                .map(|text| (path.display().to_string(), text))
                .map_err(|source| Error::Read {
                    path: path.display().to_string(),
                    source,
                })
        };
        let number = |name: &str| {
            let (path, said) = text(name)?;
            said.trim().parse::<u64>().map_err(|_| Error::Unsaid {
                path,
                said: said.lines().next().unwrap_or_default().to_owned(),
                what: "a number",
            })
        };
        let tasks = number("sys/kernel/pid_max")?.min(number("sys/kernel/threads-max")?);
        let kept = atomos_layer_memory::kept(image).map_err(Error::Kept)?;
        let own = atomos_layer_memory::own(image)
            .map_err(Error::Own)?
            .within(memory);
        let settings = image.join(SETTINGS);
        let k3s = match std::fs::read_to_string(&settings) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
            Err(source) => {
                return Err(Error::Read {
                    path: settings.display().to_string(),
                    source,
                });
            }
            Ok(said) => match said
                .lines()
                .find_map(|line| line.trim_start().strip_prefix(KUBE_RESERVED_MEMORY))
            {
                None => 0,
                Some(bytes) => bytes.trim().parse::<u64>().map_err(|_| Error::Unsaid {
                    path: settings.display().to_string(),
                    said: format!("{KUBE_RESERVED_MEMORY}{bytes}"),
                    what: "what k3s keeps of the memory as a number of bytes",
                })?,
            },
        };
        Ok(Self {
            memory,
            tasks,
            kept,
            own,
            k3s,
        })
    }
}

/// What the kubelet keeps of `machine` for what is not a pod.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reserved {
    /// The memory that is not the workload's, in bytes, less what the
    /// kubelet keeps free ([`Reserved::free`]), which the kubelet counts
    /// apart: the machine's less the bound the layers' generator lays over
    /// the workload's slice (decision 0152 §5), so that the kubelet's whole
    /// reservation -- this, k3s's own and what it keeps free -- leaves the
    /// pods what the workload's slice holds beside k3s.
    pub memory: u64,
    /// The base's tasks: what the workload's bound leaves of the kernel's.
    pub tasks: u64,
    /// The memory the kubelet keeps free, in bytes, evicting pods below it.
    pub free: u64,
    /// k3s's own tasks: one part in [`K3S_PARTS`] of the workload's bound,
    /// and one at the least.
    pub k3s: u64,
    /// The tasks the pods' group holds: the workload's bound less k3s's
    /// own ([`Reserved::k3s`]), and no more than half of the memory the
    /// kubelet leaves the pods holds of a fork bomb's processes -- what the
    /// kubelet's capacity leaves once it keeps the base's
    /// ([`Reserved::tasks`]) and [`Reserved::kube`].
    pub pods: u64,
    /// What `kube-reserved`'s `pid` keeps beside the pods: k3s's own
    /// ([`Reserved::k3s`]) and the workload's tasks the pods' memory does
    /// not hold.
    pub kube: u64,
    /// The most tasks one pod holds: one part in [`POD_PARTS`] of
    /// [`Reserved::pods`], and one at the least, as the kubelet reads a
    /// bound of none or fewer as no bound at all.
    pub pod: u64,
    /// The most pods the kubelet runs: as many as k3s's own tasks carry
    /// beside its own ([`K3S_ALONE`], [`K3S_PER_POD`]), and never more than
    /// the kubelet's own most ([`MOST_PODS`]). None where k3s's own does not
    /// carry k3s alone: no pod is better than a voter lost.
    pub most_pods: u64,
}

/// What the kubelet keeps of `machine` (decision 0152's rule).
#[must_use]
pub fn reserved(machine: Machine) -> Reserved {
    let laid = atomos_layer_memory::of(machine.memory, machine.kept, machine.own);
    let given = atomos_layer_memory::pods(machine.memory, machine.kept, machine.own, machine.k3s);
    let k3s = (laid.tasks / K3S_PARTS).max(1);
    let pods = laid.tasks.saturating_sub(k3s).min(given.tasks);
    Reserved {
        memory: given.reserved,
        tasks: machine.tasks.saturating_sub(laid.tasks),
        free: given.free,
        k3s,
        pods,
        kube: laid.tasks.saturating_sub(pods),
        pod: (pods / POD_PARTS).max(1),
        most_pods: (k3s.saturating_sub(K3S_ALONE) / K3S_PER_POD).min(MOST_PODS),
    }
}

impl Reserved {
    /// As k3s reads it: a drop-in of its configuration that adds to the
    /// kubelet's arguments.
    #[must_use]
    pub fn drop_in(&self) -> String {
        format!(
            "# Written by atomos-node: what the kubelet keeps of this machine for its base\n\
             # and for k3s, the most tasks a pod holds and the most pods it runs\n\
             # (decision 0152), from its memory and its tasks at this start.\n\
             kubelet-arg+:\n\
             \x20 - system-reserved=memory={},pid={}\n\
             \x20 - kube-reserved=pid={}\n\
             \x20 - eviction-hard=memory.available<{},{DISKS}\n\
             \x20 - pod-max-pids={}\n\
             \x20 - max-pods={}\n",
            self.memory, self.tasks, self.kube, self.free, self.pod, self.most_pods
        )
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        K3S_ALONE, K3S_PARTS, K3S_PER_POD, MOST_PODS, Machine, POD_PARTS, SETTINGS, reserved,
    };

    const GIB: u64 = 1 << 30;

    /// What k3s keeps of the memory for itself, its measured share
    /// (`atomos_config::requirements::K3S`, measurement 0136), as its
    /// settings say it.
    const K3S_MEASURED: u64 = 876_609_536;

    /// A mebibyte.
    const MIB: u64 = 1 << 20;

    /// A kernel's files under a directory of the test's own.
    fn kernel(pid_max: &str, threads_max: &str) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(directory.path().join("sys/kernel")).expect("made");
        std::fs::create_dir_all(directory.path().join("usr/lib/atomos/layers")).expect("made");
        for (name, text) in [
            ("sys/kernel/pid_max", pid_max),
            ("sys/kernel/threads-max", threads_max),
            (atomos_layer_memory::OWN_MEMORY_TEXT, OWN),
        ] {
            std::fs::write(atomos_layer_memory::under(directory.path(), name), text)
                .expect("written");
        }
        directory
    }

    /// What a router's image carries of what it holds of its own: 700 MB
    /// whatever the memory, a 39th of the memory installed, 142 MiB above
    /// 2 GiB, and what the kernel keeps before `MemTotal` as measurement
    /// 0240 read it.
    const OWN: &str =
        "held 700000000\nkept 39 0\nabove 2147483648 148897792\nbefore 83886080 35 67108864\n";

    #[test]
    fn the_machine_is_its_memory_and_the_lesser_of_the_kernel_s_two_task_limits() {
        let read = kernel("4194304\n", "31337\n");
        assert_eq!(
            Machine::read(read.path(), read.path(), Ok(4_028_876 * 1024)).expect("read"),
            Machine {
                memory: 4_028_876 * 1024,
                tasks: 31_337,
                kept: 0,
                // Of 4,350,920,488 bytes installed: 700,000,000, a 39th
                // (111,562,064) and 142 MiB, less the 225,351,464 the
                // kernel keeps before `MemTotal`, worked out apart.
                own: 735_108_392,
                // No settings of k3s's here: it keeps none.
                k3s: 0,
            }
        );
        let fewer = kernel("32768\n", "4194304\n");
        assert_eq!(
            Machine::read(fewer.path(), fewer.path(), Ok(1024 * 1024))
                .expect("read")
                .tasks,
            32_768
        );
    }

    #[test]
    fn what_k3s_keeps_of_the_memory_is_read_from_its_settings_and_a_word_there_is_refused() {
        let read = kernel("4194304\n", "15147\n");
        let memory = || Ok(1_980_120 * 1024);
        let settings = read.path().join(SETTINGS);
        std::fs::create_dir_all(settings.parent().expect("a directory")).expect("made");
        for (said, k3s) in [
            (
                "node-name: node1\nkubelet-arg:\n  - kube-reserved=memory=876609536\n",
                876_609_536,
            ),
            (
                "node-name: node1\nkubelet-arg:\n  - oom-score-adj=-998\n",
                0,
            ),
        ] {
            std::fs::write(&settings, said).expect("written");
            assert_eq!(
                Machine::read(read.path(), read.path(), memory())
                    .expect("read")
                    .k3s,
                k3s
            );
        }
        std::fs::write(&settings, "kubelet-arg:\n  - kube-reserved=memory=much\n")
            .expect("written");
        let said = Machine::read(read.path(), read.path(), memory())
            .expect_err("refused")
            .to_string();
        assert!(
            said.contains("config.yaml says \"- kube-reserved=memory=much\""),
            "{said}"
        );
        std::fs::remove_file(&settings).expect("removed");
        std::fs::create_dir(&settings).expect("a directory in its place");
        let said = atomos_error::said(
            &Machine::read(read.path(), read.path(), memory()).expect_err("refused"),
        );
        assert!(said.starts_with("reading "), "{said}");
        assert!(said.contains("config.yaml"), "{said}");
    }

    /// Verifies: REQ-BOOT-225. Technique: scenario. Oracle: specification.
    #[test]
    fn the_pods_hold_no_more_tasks_than_half_of_the_memory_k3s_leaves_them_holds() {
        // The smallest member a site's cluster takes, 2 GiB, as its kernel
        // says it under QEMU, with k3s's measured share kept for itself
        // (measurement 0136): the workload's tasks less k3s's own would
        // outlast the memory the kubelet leaves the pods, so the pods hold
        // what half of it holds of a fork bomb's processes, and the rest is
        // kept beside k3s's own.
        let memory = 1_980_120 * 1024;
        let k3s = K3S_MEASURED;
        let kept = reserved(Machine {
            memory,
            tasks: 15_147,
            kept: 0,
            own: 0,
            k3s,
        });
        let laid = atomos_layer_memory::of(memory, 0, 0);
        let left = memory - kept.memory - k3s;
        let held =
            left / atomos_layer_memory::TASKS_OF_THE_THROTTLE / atomos_layer_memory::PROCESS_COST;
        assert!(held < laid.tasks - kept.k3s, "{kept:?}");
        assert_eq!(kept.pods, held);
        assert_eq!(kept.kube + kept.pods, laid.tasks);
        assert_eq!(kept.pod, held / POD_PARTS);
        // k3s's own tasks and the pods it runs are what they were.
        let without = reserved(Machine {
            memory,
            tasks: 15_147,
            kept: 0,
            own: 0,
            k3s: 0,
        });
        assert_eq!((kept.k3s, kept.most_pods), (without.k3s, without.most_pods));
        assert_eq!(without.kube, without.k3s);
        assert!(
            kept.drop_in()
                .contains(&format!("  - kube-reserved=pid={}\n", kept.kube)),
            "{}",
            kept.drop_in()
        );
        // Where k3s keeps all the pods' memory, they hold none, and each pod
        // one, as the kubelet reads none as no bound.
        let all = reserved(Machine {
            memory,
            tasks: 15_147,
            kept: 0,
            own: 0,
            k3s: memory,
        });
        assert_eq!((all.pods, all.pod, all.kube), (0, 1, laid.tasks));
    }

    #[test]
    fn a_kernel_that_says_something_else_is_said_with_its_file() {
        for (pid_max, threads_max, expected) in [
            ("many\n", "1\n", "pid_max says \"many\", not a number"),
            ("1\n", "", "threads-max says \"\", not a number"),
        ] {
            let read = kernel(pid_max, threads_max);
            let said = Machine::read(read.path(), read.path(), Ok(1024))
                .expect_err("refused")
                .to_string();
            assert!(said.contains(expected), "{said}");
        }
        let empty = tempfile::tempdir().expect("a directory");
        let said = atomos_error::said(
            &Machine::read(empty.path(), empty.path(), Ok(1024)).expect_err("nothing there"),
        );
        assert!(said.starts_with("reading "), "{said}");
        assert!(said.contains("pid_max"), "{said}");
        // A memory the kernel did not say is said, before any file is read.
        let said = atomos_error::said(
            &Machine::read(
                empty.path(),
                empty.path(),
                Err(atomos_syscall_process::Errno::RANGE),
            )
            .expect_err("no memory"),
        );
        assert!(
            said.starts_with("the memory the machine has is not known: "),
            "{said}"
        );
    }

    #[test]
    fn the_kubelet_keeps_what_is_not_the_workload_s_in_memory_and_tasks_and_a_twentieth_free() {
        let kept = reserved(Machine {
            memory: 16 * GIB,
            tasks: 4_194_304,
            kept: 0,
            own: 0,
            k3s: 0,
        });
        // The base's floor, 1 GiB; the room kept, a twentieth or 1 GiB,
        // and the workload's swap, an eighth: what the workload's slice is
        // bounded at is left, with what the kubelet keeps free counted
        // apart.
        let laid = atomos_layer_memory::of(16 * GIB, 0, 0);
        assert_eq!(laid.most, 16 * GIB - GIB - GIB - 2 * GIB);
        assert_eq!(kept.memory + kept.free, 4 * GIB);
        // The workload's tasks, as many processes as half of its throttle
        // holds, are k3s's and the pods'; the rest of the kernel's the
        // base's.
        assert_eq!(laid.tasks, 20_971);
        assert_eq!(kept.tasks, 4_194_304 - 20_971);
        assert_eq!(
            (kept.k3s, kept.pods, kept.pod, kept.most_pods),
            (2_621, 18_350, 4_587, 110)
        );
        assert_eq!(kept.free, 16 * GIB / 20);
        // A small machine keeps the kubelet's own least free.
        assert_eq!(
            reserved(Machine {
                memory: GIB,
                tasks: 100,
                kept: 0,
                own: 0,
                k3s: 0,
            })
            .free,
            100 * MIB
        );
        assert_eq!(
            kept.drop_in(),
            "# Written by atomos-node: what the kubelet keeps of this machine for its base\n\
             # and for k3s, the most tasks a pod holds and the most pods it runs\n\
             # (decision 0152), from its memory and its tasks at this start.\n\
             kubelet-arg+:\n  - system-reserved=memory=3435973837,pid=4173333\n  \
             - kube-reserved=pid=2621\n  - \
             eviction-hard=memory.available<858993459,nodefs.available<10%,\
             nodefs.inodesFree<5%,imagefs.available<15%,imagefs.inodesFree<5%\n  \
             - pod-max-pids=4587\n  - max-pods=110\n"
        );
    }

    /// Verifies: REQ-BOOT-225. Technique: boundary. Oracle: specification.
    #[test]
    fn the_tasks_are_divided_by_the_workload_s_bound_on_every_machine_s_size() {
        // The smallest member a site's cluster takes, 2 GiB (decision
        // 0148), as its kernel says it under QEMU (measurement 0488), and
        // larger ones: k3s's own, the pods' and one pod's, from the
        // workload's bound alone, and the most pods k3s's own carries;
        // and the pods' and one pod's where k3s keeps its measured share of
        // the memory for itself (the manual's workloads page): on 2 and
        // 4 GiB the pods' memory holds fewer tasks than the bound leaves.
        for (memory, workload, k3s, pods, pod, most_pods, kept_pods, kept_pod) in [
            (1_980_120 * 1024, 1_591, 198, 1_393, 348, 13, 422, 105),
            (2 * GIB, 1_685, 210, 1_475, 368, 14, 531, 132),
            (4 * GIB, 3_370, 421, 2_949, 737, 30, 2_590, 647),
            (8 * GIB, 8_613, 1_076, 7_537, 1_884, 80, 7_537, 1_884),
            (16 * GIB, 20_971, 2_621, 18_350, 4_587, 110, 18_350, 4_587),
            (
                64 * GIB,
                91_001,
                11_375,
                79_626,
                19_906,
                110,
                79_626,
                19_906,
            ),
        ] {
            let kept = reserved(Machine {
                memory,
                tasks: 15_147,
                kept: 0,
                own: 0,
                k3s: 0,
            });
            assert_eq!(atomos_layer_memory::of(memory, 0, 0).tasks, workload);
            assert_eq!(
                (kept.k3s, kept.pods, kept.pod, kept.most_pods),
                (k3s, pods, pod, most_pods),
                "{memory}"
            );
            assert_eq!(kept.tasks, 15_147_u64.saturating_sub(workload));
            let measured = reserved(Machine {
                memory,
                tasks: 15_147,
                kept: 0,
                own: 0,
                k3s: K3S_MEASURED,
            });
            assert_eq!(
                (
                    measured.k3s,
                    measured.pods,
                    measured.pod,
                    measured.most_pods
                ),
                (k3s, kept_pods, kept_pod, most_pods),
                "{memory}"
            );
        }
        // A database of 100 connections in one pod -- PostgreSQL's server,
        // a process for each connection, its own dozen beside them (the
        // checkpointer, the writers, the autovacuum launcher and its three
        // workers, the archiver, a WAL sender, three I/O workers) and the
        // operator's manager's threads, 150 at the most -- holds less than
        // half of a pod's bound on the smallest member.
        let smallest = reserved(Machine {
            memory: 1_980_120 * 1024,
            tasks: 15_147,
            kept: 0,
            own: 0,
            k3s: 0,
        });
        assert!(150 * 2 <= smallest.pod, "{smallest:?}");
        // As many pods as it runs leave k3s its own at its most.
        assert!(K3S_ALONE + smallest.most_pods * K3S_PER_POD <= smallest.k3s);
        // A machine whose workload holds one task gives k3s it, and each
        // pod one, as the kubelet reads none as no bound; and runs no pod,
        // as k3s's own does not carry k3s alone.
        let least = reserved(Machine {
            memory: 0,
            tasks: 0,
            kept: 0,
            own: 0,
            k3s: 0,
        });
        assert_eq!(
            (least.k3s, least.pods, least.pod, least.most_pods),
            (1, 0, 1, 0)
        );
        // The first pod is run where k3s's own carries k3s and one pod, and
        // not one task below.
        for (k3s, most_pods) in [
            (K3S_ALONE + K3S_PER_POD - 1, 0),
            (K3S_ALONE + K3S_PER_POD, 1),
        ] {
            let workload = k3s * K3S_PARTS;
            let memory = (0_u64..=16 << 10)
                .map(|mebibytes| mebibytes * MIB)
                .find(|memory| atomos_layer_memory::of(*memory, 0, 0).tasks >= workload)
                .expect("a memory");
            let kept = reserved(Machine {
                memory,
                tasks: 15_147,
                kept: 0,
                own: 0,
                k3s: 0,
            });
            assert_eq!(kept.k3s, k3s, "{memory}");
            assert_eq!(kept.most_pods, most_pods, "{memory}");
        }
    }

    /// Requirement: decision 0152 §5 and 0148 (archreview-r50 R50-13) --
    /// the kubelet reserves the machine's memory less what the workload's
    /// slice is bounded at and less what it keeps free, by the one
    /// arithmetic the layers' generator lays the bound by. Technique:
    /// boundary values of the machine's memory -- the floor's least and its
    /// most, the room's least and its twentieth, a large machine -- with
    /// nothing kept beside and with a seat session's 38 %, the machine
    /// holding nothing of its own and a router's 700 MB. Oracle: the
    /// generator's `atomos_layer_memory::of`, the one function both read.
    #[test]
    fn the_kubelet_reserves_the_memory_less_the_workload_s_most_and_its_free() {
        for memory in [GIB, 4 * GIB, 8 * GIB, 16 * GIB, 20 * GIB, 256 * GIB] {
            for share in [0, 38] {
                for own in [0, 700_000_000] {
                    let kept = reserved(Machine {
                        memory,
                        tasks: 4_194_304,
                        kept: share,
                        own,
                        k3s: 0,
                    });
                    let laid = atomos_layer_memory::of(memory, share, own);
                    assert_eq!(
                        kept.memory,
                        memory - laid.most - kept.free,
                        "{memory}, {share}%, {own}"
                    );
                    assert_eq!(
                        kept.tasks,
                        4_194_304 - laid.tasks,
                        "{memory}, {share}%, {own}"
                    );
                }
            }
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-BOOT-225. Technique: property. Oracle: invariant.
        #[test]
        fn what_is_kept_never_takes_the_machine_whole(
            memory in 0_u64..(1 << 44),
            tasks in 0_u64..(1 << 23),
            share in 0_u8..=100,
            own in 0_u64..(1 << 44),
            k3s in 0_u64..(1 << 44),
        ) {
            let kept = reserved(Machine { memory, tasks, kept: share, own, k3s });
            let laid = atomos_layer_memory::of(memory, share, own);
            // What the pods and k3s may hold is the workload's, and no
            // more.
            prop_assert!(memory.saturating_sub(kept.memory).saturating_sub(kept.free) <= laid.most);
            prop_assert!(kept.memory + kept.free >= memory - laid.most);
            prop_assert!(kept.memory <= memory);
            prop_assert!(kept.tasks <= tasks);
            // What the pods are given beyond the reservation is the
            // workload's bound and no more.
            prop_assert!(tasks.saturating_sub(kept.tasks) <= laid.tasks);
            prop_assert!(kept.tasks + laid.tasks >= tasks);
            prop_assert!(kept.free >= 100 * MIB);
            // What is kept beside the pods and the pods' fill the
            // workload's bound, k3s's own kept whole; and two pods at their
            // bounds leave the others at least as many as they hold.
            prop_assert_eq!(kept.kube + kept.pods, laid.tasks);
            prop_assert!(kept.kube >= kept.k3s);
            // The pods hold no more than half of the memory the kubelet
            // leaves them holds of a fork bomb's processes, and lose no task
            // to it where k3s keeps none.
            let left = memory.saturating_sub(kept.memory).saturating_sub(k3s);
            prop_assert!(
                kept.pods
                    * atomos_layer_memory::TASKS_OF_THE_THROTTLE
                    * atomos_layer_memory::PROCESS_COST
                    <= left
            );
            prop_assert!(k3s > 0 || kept.kube == kept.k3s);
            prop_assert!(kept.k3s >= 1 && kept.pod >= 1);
            prop_assert!(kept.k3s * K3S_PARTS <= laid.tasks.max(K3S_PARTS));
            prop_assert!(kept.pod * POD_PARTS <= kept.pods.max(POD_PARTS));
            prop_assert!(2 * kept.pod <= kept.pods.saturating_sub(2 * kept.pod).max(2));
            // The pods it runs never leave k3s short of its own, and it
            // runs the kubelet's most where k3s's own carries them.
            prop_assert!(kept.most_pods <= MOST_PODS);
            let carried = |pods: u64| K3S_ALONE + pods * K3S_PER_POD;
            prop_assert!(kept.most_pods == 0 || carried(kept.most_pods) <= kept.k3s);
            prop_assert!(kept.most_pods == MOST_PODS || carried(kept.most_pods + 1) > kept.k3s);
        }
    }
}
