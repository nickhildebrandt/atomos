// SPDX-License-Identifier: Apache-2.0

//! What a machine has free now, for programs about to be started (roadmap
//! M0.146): its memory and its processors' idle share -- what `atomos
//! test` sizes how many machines it boots at once by, never more than
//! this. The memory is read by the one readers the core technologies' rule
//! of 2026-12-26 asks for, which the CI's driver reads it by too:
//! `/proc/meminfo` by `atomos_syscall_process::meminfo`, the process's
//! group, the bounds along its path and what each bounded group holds by
//! `atomos_syscall_process::control_group`; the processors' ticks of
//! `/proc/stat` and what it accounts them to by
//! `atomos_syscall_process::processor_ticks`, the CI's driver's reader of
//! them too: their states added up for how many are idle
//! ([`processor_ticks()`]), and each processor's whole account and the steal
//! for what a virtual machine's host took ([`processors_accounted`],
//! [`crate::taken`]).
//!
//! | What | Where the kernel says it | Why that and not another |
//! | --- | --- | --- |
//! | The machine's | `MemAvailable` of `/proc/meminfo` | The kernel's own estimate of what can be given to programs without swapping: the free pages above the watermarks, and the page cache and reclaimable slabs it would give back. `MemFree` leaves out the page cache, which a build just filled; `sysinfo(2)`'s `freeram` is `MemFree` |
//! | The control group's | the bound, `memory.max`, less what the group holds that the kernel cannot take back at once (`control_group::Group::memory_held`: `memory.current` less the file pages on its reclaim lists and its reclaimable slab of `memory.stat`), of the process's group (`/proc/self/cgroup`, cgroup v2's `0::` line) and of every group above it in `/sys/fs/cgroup` that is bounded (`control_group::bounded`) | A group's bound holds whatever the machine has free: a service or a container bound to 8 GiB on a machine of 256 is killed at 8. Its use counts the page cache charged to it, which a build just filled and which the group reclaims before it fails, as the machine's `MemAvailable` counts it free. The tightest room along the path is the group's -- as the CI's driver reads a run's room |
//! | The processors' | the ticks every processor spent in each state, `/proc/stat`'s first line, and its processors, its `cpu<N>` lines, read at the two ends of a window the caller waits | The kernel counts time, and no event says that a processor stays idle: the share of the window the processors spent idle or waiting for input and output, times their number, is how many were idle. The load (`/proc/loadavg`) counts the tasks that want a processor, averaged over a minute that lags; a load of thousands was read at 41 % busy (2026-12-26) |
//!
//! The free memory is the less of the machine's and the groups'. A group
//! without a bound (`max`), a group not handed the memory controller, a
//! group the file system does not show (a process in a container without
//! cgroupfs), a group outside the process's control-group namespace (its
//! path climbs, `..`) and a machine of cgroup v1 alone bound nothing: the
//! machine's then holds. A bound that is there and cannot be read is an
//! error, never "no bound". What is read is read under a root the caller
//! hands, as [`crate::inventory`] reads. The group's side,
//! `control_group::tightest`, is the one rule of a group's room, which the
//! engine holds a build's room to and the CI's driver admits a run's
//! machines by as well.
//!
//! **One reader in the workspace.** What a process has free is read here
//! and nowhere else -- `atomos test`'s plan, the engine's build room and
//! its host check, and a run of several builds read it here --, the files
//! beneath it by their one readers alone and a group's room by the one
//! rule of it (`control_group::tightest`), which the CI's driver, which
//! links no atomos-hardware (decision 0200), admits a run's machines by
//! too. What holds it: the `lint` stage's C-FORMATS-4, under which only
//! the owners it lists name `memory.current`, `memory.stat`, `/proc/stat`
//! and `/proc/meminfo`; and a property test below, which takes a group's
//! room as the one reader of a group's memory says it, whatever its bound,
//! use and cache (`a_group_s_room_is_its_bound_less_what_it_holds`).

use std::path::Path;

use atomos_syscall_process::control_group::{self, tightest::tightest};
use atomos_syscall_process::processor_ticks::{self, Accounted, Ticks};

use crate::inventory::{Unread, malformed, text};

/// Where the kernel says what memory the machine has free.
const MEMINFO: &str = "proc/meminfo";

/// The process's control groups, a line a hierarchy.
const OWN_GROUPS: &str = "proc/self/cgroup";

/// Where cgroup v2's hierarchy is mounted.
const GROUPS: &str = "sys/fs/cgroup";

/// Where the kernel counts the time every processor spent in each state,
/// and the tasks its scheduler holds: the crate's one name of it.
pub(crate) const STAT: &str = "proc/stat";

/// Why the memory a machine has free was not read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `/proc/meminfo` could not be read, is not the kernel's account of
    /// the memory as its one parser reads it, or says no `MemAvailable`.
    #[error(transparent)]
    Machine(#[from] Unread),
    /// A bound of a group the process is in, or what a bounded group
    /// holds, is there and could not be read.
    #[error(transparent)]
    Group(#[from] control_group::Error),
}

/// The memory free under `root` -- the machine's or the room of the
/// process's groups, the less of them -- in bytes.
///
/// # Errors
///
/// [`Error::Machine`] where `/proc/meminfo` cannot be read, is not as the
/// kernel writes it or says no `MemAvailable`, which every kernel since
/// 3.14 writes; [`Error::Group`] where a group on the process's path that
/// is shown and handed the memory controller says no list of controllers,
/// no bound or no use the kernel writes, or a bounded group's `memory.stat`
/// says none of what the kernel takes back.
pub fn memory(root: &Path) -> Result<u64, Error> {
    let path = root.join(MEMINFO);
    let said = text(&path)?;
    let machine = atomos_syscall_process::meminfo::read(said.as_bytes())
        .ok()
        .and_then(|account| account.bytes("MemAvailable"))
        .ok_or_else(|| malformed(&path, &said))?;
    // No such file: no hierarchy, so no group's bound.
    let own = text(&root.join(OWN_GROUPS)).unwrap_or_default();
    Ok(tightest(&root.join(GROUPS), &own)?.map_or(machine, |group| group.left.min(machine)))
}

/// The ticks the processors of the machine under `root` spent until now.
///
/// # Errors
///
/// [`Unread`] where `/proc/stat` cannot be read or its first line is not
/// of its form.
pub fn processor_ticks(root: &Path) -> Result<Ticks, Unread> {
    let path = root.join(STAT);
    let said = text(&path)?;
    processor_ticks::read(&said).ok_or_else(|| malformed(&path, &said))
}

/// How many processors were idle between `before` and `after`, two
/// readings of one machine: the share of the time between them its
/// processors spent idle, times their number, whole processors only. None
/// where no time passed between them, they are of different numbers of
/// processors, or `after` counts less than `before` -- no two readings of
/// one machine in that order.
#[must_use]
pub fn idle(before: Ticks, after: Ticks) -> Option<u64> {
    if before.processors != after.processors {
        return None;
    }
    let all = after.all.checked_sub(before.all).filter(|all| *all > 0)?;
    let busy = after.busy.checked_sub(before.busy)?;
    let resting = all.checked_sub(busy)?;
    let idle = u128::from(resting) * u128::from(after.processors) / u128::from(all);
    u64::try_from(idle).ok()
}

/// How many processors of the machine under `root` are idle: its ticks
/// read, `wait` waited -- the window, which the caller sets and pauses for
/// -- and read again ([`idle`]). `None` where the two readings say no
/// window ([`idle`]'s).
///
/// # Errors
///
/// [`Unread`] where `/proc/stat` cannot be read either time, or says what
/// the kernel does not write there.
pub fn idle_over(root: &Path, wait: impl FnOnce()) -> Result<Option<u64>, Unread> {
    let before = processor_ticks(root)?;
    wait();
    let after = processor_ticks(root)?;
    Ok(idle(before, after))
}

/// The length of a tick of `/proc/stat`: `USER_HZ`, a hundredth of a
/// second on every architecture Linux exports it for, whatever the
/// kernel's own `HZ` (`proc_stat(5)`, `times(2)`).
pub const TICK: std::time::Duration = std::time::Duration::from_millis(10);

/// The ticks the processors of the machine under `root` were accounted
/// until now (`atomos_syscall_process::processor_ticks::accounted`).
///
/// # Errors
///
/// [`Unread`] where `/proc/stat` cannot be read or does not account the
/// processors as the kernel writes it.
pub fn processors_accounted(root: &Path) -> Result<Accounted, Unread> {
    let path = root.join(STAT);
    let said = text(&path)?;
    processor_ticks::accounted(&said).ok_or_else(|| malformed(&path, &said))
}

/// The ticks the processors of the machine under `root` spent and what
/// they were accounted, both of one reading of `/proc/stat`: one moment
/// ([`processor_ticks()`], [`processors_accounted`]).
///
/// # Errors
///
/// [`Unread`] where `/proc/stat` cannot be read, or its first line or a
/// processor's is not of its form.
pub fn processors_read(root: &Path) -> Result<(Ticks, Accounted), Unread> {
    let path = root.join(STAT);
    let said = text(&path)?;
    processor_ticks::read(&said)
        .zip(processor_ticks::accounted(&said))
        .ok_or_else(|| malformed(&path, &said))
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::control_group;
    use proptest::prelude::*;

    use super::{Error, Ticks, idle, idle_over, memory, processor_ticks, processors_read};
    use crate::inventory::Unread;

    /// `/proc/stat` as a kernel of 6.12 writes it on a machine of two
    /// processors, cut after them.
    const STAT: &str = "cpu  4705 356 584 3699 23 23 0 0 0 0\n\
                        cpu0 1393 280 307 1859 8 21 0 0 0 0\n\
                        cpu1 3312 76 277 1840 15 2 0 0 0 0\n\
                        intr 114930548 113199788 3 0 5 263 0 0 0 1 0 0 0 0 0 0 0\n";

    /// `/proc/meminfo` as a kernel of 6.12 writes it, cut to its first
    /// lines.
    const MEMINFO: &str = "MemTotal:       263943036 kB\nMemFree:        43046156 kB\n\
                           MemAvailable:   247548312 kB\nBuffers:         1201104 kB\n\
                           Cached:         199120348 kB\n";

    /// What [`MEMINFO`] says is available, in bytes.
    const AVAILABLE: u64 = 247_548_312 * 1024;

    /// A group's `memory.stat` of nothing the kernel can take back at once,
    /// cut to the lines around those read.
    const NO_CACHE: &str =
        "anon 3221225472\nfile 0\nactive_file 0\ninactive_file 0\nslab_reclaimable 0\n";

    /// A root of a machine's files: `/proc/meminfo`, the process's group
    /// and the hierarchy's files, each where given -- every group from the
    /// mount down to each file's handed the memory controller, as a
    /// machine's are, where its `cgroup.controllers` is not given, and
    /// beside each group's `memory.current` a `memory.stat` of nothing to
    /// take back, where none is given.
    fn rooted(meminfo: &str, own: Option<&str>, files: &[(&str, &str)]) -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir_all(root.path().join("proc/self")).expect("made");
        std::fs::write(root.path().join(super::MEMINFO), meminfo).expect("written");
        if let Some(own) = own {
            std::fs::write(root.path().join(super::OWN_GROUPS), own).expect("written");
        }
        let groups = root.path().join(super::GROUPS);
        for (path, said) in files {
            let path = groups.join(path);
            let directory = path.parent().expect("a directory");
            std::fs::create_dir_all(directory).expect("made");
            for group in directory
                .ancestors()
                .take_while(|group| group.starts_with(&groups))
            {
                let controllers = group.join("cgroup.controllers");
                if !controllers.exists() {
                    std::fs::write(controllers, "cpu memory pids\n").expect("written");
                }
            }
            std::fs::write(&path, said).expect("written");
            let stat = directory.join("memory.stat");
            if path.ends_with("memory.current") && !stat.exists() {
                std::fs::write(stat, NO_CACHE).expect("written");
            }
        }
        root
    }

    /// Verifies: REQ-TEST-852. Technique: partition. Oracle: specification.
    #[test]
    fn the_machine_s_free_memory_is_what_the_kernel_could_give_without_swapping() {
        // Not MemFree, which the page cache takes from.
        let root = rooted(MEMINFO, None, &[]);
        assert_eq!(memory(root.path()).ok(), Some(AVAILABLE));
    }

    /// Verifies: REQ-TEST-852. Technique: partition. Oracle: specification
    /// (`/proc/meminfo` as its one parser reads it).
    #[test]
    fn a_meminfo_without_mem_available_says_nothing_free() {
        for written in [
            "MemTotal: 1 kB\nMemFree: 1 kB\n",
            "MemAvailable: many kB\n",
            "MemAvailable: 12 MB\n",
            "MemAvailable: -1 kB\n",
            "MemAvailable: 012 kB\n",
            "MemAvailable: 18446744073709551615 kB\n",
            // A count, not a size.
            "MemAvailable: 12\n",
            // The one parser refuses the whole account for a line of it.
            "MemAvailable: 12 kB\nMemAvailable: 12 kB\n",
            "MemAvailable: 12 kB\nBuffers 1 kB\n",
        ] {
            let root = rooted(written, None, &[]);
            assert!(
                matches!(
                    memory(root.path()),
                    Err(Error::Machine(Unread::Malformed { .. }))
                ),
                "{written:?}"
            );
        }
        let gone = tempfile::tempdir().expect("a directory of the test's own");
        assert!(matches!(
            memory(gone.path()),
            Err(Error::Machine(Unread::File { .. }))
        ));
    }

    /// Verifies: REQ-TEST-852. Technique: partition. Oracle: specification.
    #[test]
    fn a_group_s_limit_holds_where_it_leaves_less_than_the_machine_has() {
        // 8 GiB for the service, 3 of them used: 5 are free to it, of the
        // machine's 236.
        let own = "0::/system.slice/build.service\n";
        let root = rooted(
            MEMINFO,
            Some(own),
            &[
                ("system.slice/build.service/memory.max", "8589934592\n"),
                ("system.slice/build.service/memory.current", "3221225472\n"),
                ("system.slice/memory.max", "max\n"),
                ("system.slice/memory.current", "99999999999\n"),
            ],
        );
        assert_eq!(memory(root.path()).ok(), Some(5 << 30));
    }

    /// Verifies: REQ-TEST-852. Technique: boundary. Oracle: specification.
    #[test]
    fn the_tightest_room_along_the_path_is_the_group_s() {
        // The slice above leaves 1 GiB, the service 5: the slice's holds.
        let root = rooted(
            MEMINFO,
            Some("0::/user.slice/session.scope\n"),
            &[
                ("user.slice/session.scope/memory.max", "8589934592\n"),
                ("user.slice/session.scope/memory.current", "3221225472\n"),
                ("user.slice/memory.max", "17179869184\n"),
                ("user.slice/memory.current", "16106127360\n"),
            ],
        );
        assert_eq!(memory(root.path()).ok(), Some(1 << 30));
        // A group past its limit, as one that reclaims is for a moment,
        // has no room at all.
        let full = rooted(
            MEMINFO,
            Some("0::/full\n"),
            &[
                ("full/memory.max", "1024\n"),
                ("full/memory.current", "4096\n"),
            ],
        );
        assert_eq!(memory(full.path()).ok(), Some(0));
    }

    /// Verifies: REQ-TEST-852. Technique: partition. Oracle: specification.
    #[test]
    fn the_machine_holds_where_no_group_limits() {
        // A limit larger than the machine has free.
        let roomy = rooted(
            MEMINFO,
            Some("0::/big\n"),
            &[
                ("big/memory.max", "1099511627776\n"),
                ("big/memory.current", "0\n"),
            ],
        );
        assert_eq!(memory(roomy.path()).ok(), Some(AVAILABLE));
        for own in [
            // cgroup v1 alone: no `0::` line.
            "12:memory:/user.slice\n",
            // A group outside the process's namespace.
            "0::/../elsewhere\n",
            // The root itself, where no hierarchy is mounted.
            "0::/\n",
            // A group the file system does not show.
            "0::/not/mounted/here\n",
        ] {
            let root = rooted(MEMINFO, Some(own), &[]);
            assert_eq!(memory(root.path()).ok(), Some(AVAILABLE), "{own:?}");
        }
        // The hierarchy's root, which has no limit file; and a group the
        // memory controller is not handed to, whose limit binds nothing.
        let top = rooted(MEMINFO, Some("0::/\n"), &[("cgroup.procs", "1\n")]);
        assert_eq!(memory(top.path()).ok(), Some(AVAILABLE));
        let unhanded = rooted(
            MEMINFO,
            Some("0::/plain\n"),
            &[
                ("plain/cgroup.controllers", "cpu pids\n"),
                ("plain/memory.max", "1\n"),
            ],
        );
        assert_eq!(memory(unhanded.path()).ok(), Some(AVAILABLE));
    }

    /// Verifies: REQ-TEST-852. Technique: partition. Oracle: specification
    /// -- a bound that is there and cannot be read is never taken for none.
    #[test]
    fn a_group_s_file_that_says_what_the_kernel_does_not_write_is_refused() {
        let refused = |files: &[(&str, &str)]| {
            let root = rooted(MEMINFO, Some("0::/odd\n"), files);
            memory(root.path())
        };
        for (max, used) in [("8 GiB\n", "0\n"), ("8589934592\n", "lots\n")] {
            assert!(
                matches!(
                    refused(&[("odd/memory.max", max), ("odd/memory.current", used)]),
                    Err(Error::Group(control_group::Error::Uncounted { .. }))
                ),
                "{max:?} {used:?}"
            );
        }
        // A limit without its use beside it.
        assert!(matches!(
            refused(&[("odd/memory.max", "1\n")]),
            Err(Error::Group(control_group::Error::Io { .. }))
        ));
        // A use without what of it the kernel takes back.
        assert!(matches!(
            refused(&[
                ("odd/memory.max", "1\n"),
                ("odd/memory.stat", "anon 1\nfile 0\n"),
                ("odd/memory.current", "0\n"),
            ]),
            Err(Error::Group(control_group::Error::MemoryStatUnread { .. }))
        ));
        let root = rooted(MEMINFO, Some("0::/odd\n"), &[("odd/memory.max", "1\n")]);
        std::fs::write(
            root.path().join(super::GROUPS).join("odd/memory.current"),
            "0\n",
        )
        .expect("written");
        assert!(matches!(
            memory(root.path()),
            Err(Error::Group(control_group::Error::Io { .. }))
        ));
        // A group above whose controllers cannot be read.
        let root = rooted(MEMINFO, Some("0::/odd\n"), &[("odd/memory.max", "max\n")]);
        std::fs::remove_file(root.path().join(super::GROUPS).join("cgroup.controllers"))
            .expect("removed");
        assert!(matches!(
            memory(root.path()),
            Err(Error::Group(control_group::Error::Io { .. }))
        ));
    }

    /// Verifies: REQ-TEST-852. Technique: boundary. Oracle: specification
    /// -- what a group holds that the kernel can take back at once is
    /// room, as the machine's `MemAvailable` counts it free; what it holds
    /// besides, none.
    #[test]
    fn a_group_s_page_cache_it_could_give_back_is_room() {
        // 8 GiB, 7 used, 4 of them page cache and reclaimable slab: 5 free.
        let with = |file: &str, slab: &str| {
            rooted(
                MEMINFO,
                Some("0::/build\n"),
                &[
                    ("build/memory.max", "8589934592\n"),
                    (
                        "build/memory.stat",
                        &format!(
                            "anon 3221225472\nactive_file {file}\ninactive_file {file}\n\
                             slab_reclaimable {slab}\n"
                        ),
                    ),
                    ("build/memory.current", "7516192768\n"),
                ],
            )
        };
        assert_eq!(
            memory(with("1610612736", "1073741824").path()).ok(),
            Some(5 << 30)
        );
        assert_eq!(memory(with("0", "0").path()).ok(), Some(1 << 30));
        // More said to be taken back than is used: the whole limit, no more.
        assert_eq!(memory(with("9999999999", "0").path()).ok(), Some(8 << 30));
    }

    /// Verifies: REQ-TEST-852. Technique: partition (a machine's file, none,
    /// one out of the kernel's form). Oracle: specification -- the file
    /// read whole by its one reader
    /// (`atomos_syscall_process::processor_ticks`), whose own tests hold
    /// its syntax.
    #[test]
    fn the_processors_ticks_are_read_under_the_root() {
        let machine = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir_all(machine.path().join("proc")).expect("made");
        std::fs::write(machine.path().join(super::STAT), STAT).expect("written");
        assert_eq!(
            processor_ticks(machine.path()).ok(),
            Some(Ticks {
                busy: 4705 + 356 + 584 + 23,
                all: 4705 + 356 + 584 + 3699 + 23 + 23,
                processors: 2,
            })
        );
        let gone = tempfile::tempdir().expect("a directory of the test's own");
        assert!(matches!(
            processor_ticks(gone.path()),
            Err(Unread::File { .. })
        ));
        std::fs::create_dir_all(gone.path().join("proc")).expect("made");
        std::fs::write(gone.path().join(super::STAT), "cpu\n").expect("written");
        assert!(matches!(
            processor_ticks(gone.path()),
            Err(Unread::Malformed { .. })
        ));
    }

    /// Verifies: REQ-TEST-852. Technique: decision-table. Oracle:
    /// specification -- the share of the window spent idle, times the
    /// processors, whole processors only.
    #[test]
    fn the_processors_idle_are_the_window_s_idle_share_of_them() {
        let at = |busy, all| Ticks {
            busy,
            all,
            processors: 8,
        };
        let start = at(1000, 5000);
        for (after, idle_ones) in [
            // Every processor busy throughout.
            (at(1800, 5800), Some(0)),
            // None busy.
            (at(1000, 5800), Some(8)),
            // Half busy: four idle.
            (at(1400, 5800), Some(4)),
            // A processor and a half idle: one, never a part of one.
            (at(1650, 5800), Some(1)),
            // No time passed.
            (at(1000, 5000), None),
            // Counted backwards: no later reading of the machine.
            (at(900, 5800), None),
            (at(1000, 4999), None),
            // More busy than all the time.
            (at(1900, 5800), None),
        ] {
            assert_eq!(idle(start, after), idle_ones, "{after:?}");
        }
        let other = Ticks {
            processors: 4,
            ..at(1000, 5800)
        };
        assert_eq!(idle(start, other), None, "another machine's");
    }

    /// Verifies: REQ-TEST-852. Technique: scenario. Oracle: specification.
    #[test]
    fn the_idle_processors_are_read_across_the_window_waited() {
        let root = rooted(MEMINFO, None, &[]);
        let stat = root.path().join(super::STAT);
        std::fs::write(&stat, STAT).expect("written");
        // Over the window, 300 ticks of each processor's 600 busy: one idle.
        let later = "cpu  5005 356 584 3999 23 23 0 0 0 0\ncpu0 1\ncpu1 1\n";
        let window = || std::fs::write(&stat, later).expect("written");
        assert_eq!(idle_over(root.path(), window).ok(), Some(Some(1)));
        // The same reading twice: no window.
        assert_eq!(idle_over(root.path(), || ()).ok(), Some(None));
        // Unread at the window's end.
        let gone = || std::fs::remove_file(&stat).expect("removed");
        assert!(matches!(
            idle_over(root.path(), gone),
            Err(Unread::File { .. })
        ));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-TEST-852. Technique: property. Oracle: relation.
        ///
        /// However the window's ticks fall, no more processors are idle
        /// than the machine has, and more busy ticks never make more idle.
        #[test]
        fn never_more_idle_than_there_are(
            processors in 1_u64..1024,
            all in 1_u64..u64::from(u32::MAX),
            busy_share in 0_u64..=1000,
        ) {
            let start = Ticks { busy: 0, all: 0, processors };
            let busy = all / 1000 * busy_share;
            let idle_ones = idle(start, Ticks { busy, all, processors }).expect("a window");
            prop_assert!(idle_ones <= processors);
            let busier = Ticks { busy: (busy + 1).min(all), all, processors };
            prop_assert!(idle(start, busier).expect("a window") <= idle_ones);
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-TEST-852. Technique: property. Oracle: relation and
        /// differential (the one reader of a group's memory,
        /// `control_group::Group::memory_left`).
        ///
        /// Whatever a group's bound, use and page cache, its room is never
        /// more than its bound nor less than none, the memory free never
        /// more than the machine's, and the room the one reader of a
        /// group's memory says: no second reckoning of it here.
        #[test]
        fn a_group_s_room_is_its_bound_less_what_it_holds(
            bound in any::<u64>(),
            using in any::<u64>(),
            cached in 0..=u64::MAX / 4,
        ) {
            let root = rooted(
                MEMINFO,
                Some("0::/g\n"),
                &[
                    (
                        "g/memory.stat",
                        &format!(
                            "anon 0\nactive_file {cached}\ninactive_file {cached}\n\
                             slab_reclaimable {cached}\n"
                        ),
                    ),
                    ("g/memory.max", &format!("{bound}\n")),
                    ("g/memory.current", &format!("{using}\n")),
                ],
            );
            let free = memory(root.path()).expect("read");
            let held = using.saturating_sub(cached * 3);
            prop_assert_eq!(free, bound.saturating_sub(held).min(AVAILABLE));
            let left = control_group::Group::at(root.path().join(super::GROUPS).join("g"))
                .memory_left()
                .expect("read")
                .expect("bounded");
            prop_assert_eq!(free, left.min(AVAILABLE));
        }
    }

    /// Verifies: REQ-TEST-894, REQ-TEST-852. Technique: partition (a
    /// machine's file, none, one whose processors' lines are cut).
    /// Oracle: specification -- the file read once under the root by its
    /// one reader (`atomos_syscall_process::processor_ticks`), whose own
    /// tests hold its syntax: both figures of one reading, or neither.
    #[test]
    fn the_processors_ticks_and_account_are_one_reading_under_the_root() {
        let machine = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir_all(machine.path().join("proc")).expect("made");
        std::fs::write(machine.path().join(super::STAT), STAT).expect("written");
        let (ticks, accounted) = processors_read(machine.path()).expect("read");
        assert_eq!(processor_ticks(machine.path()).ok(), Some(ticks));
        assert_eq!(accounted.steal, 0);
        assert_eq!(accounted.each, vec![(0, 3868), (1, 5522)]);
        std::fs::write(
            machine.path().join(super::STAT),
            "cpu  1 2 3 4 5 6 7 8\ncpu0 1 2 3\n",
        )
        .expect("written");
        assert!(matches!(
            processors_read(machine.path()),
            Err(Unread::Malformed { .. })
        ));
        let gone = tempfile::tempdir().expect("a directory of the test's own");
        assert!(matches!(
            processors_read(gone.path()),
            Err(Unread::File { .. })
        ));
    }
}
