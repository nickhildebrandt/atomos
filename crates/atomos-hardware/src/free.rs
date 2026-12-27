// SPDX-License-Identifier: Apache-2.0

//! What a machine has free now, for programs about to be started (roadmap
//! M0.146): its memory and its processors' idle share -- what `atomos
//! test` sizes how many machines it boots at once by, never more than
//! this -- and the memory limit of the process's control group, which the
//! CI's driver plans its jobs within. The one reader of each in the
//! workspace (the core technologies' rule, 2026-12-26): `/proc/meminfo`'s
//! `MemAvailable` and `MemTotal`, the control groups' `memory.*` files
//! along the process's path, and `/proc/stat`'s processors' ticks.
//!
//! | What | Where the kernel says it | Why that and not another |
//! | --- | --- | --- |
//! | The machine's | `MemAvailable` of `/proc/meminfo` | The kernel's own estimate of what can be given to programs without swapping: the free pages above the watermarks, and the page cache and reclaimable slabs it would give back. `MemFree` leaves out the page cache, which a build just filled; `sysinfo(2)`'s `freeram` is `MemFree` |
//! | The control group's | `memory.max` less the group's working set -- `memory.current` less the page cache it could give back first, `inactive_file` of `memory.stat` -- of the process's group (`/proc/self/cgroup`, cgroup v2's `0::` line) and of every group above it in `/sys/fs/cgroup` | A group's limit holds whatever the machine has free: a service or a container limited to 8 GiB on a machine of 256 is killed at 8. Its use counts the page cache charged to it, which a build just filled and which the group reclaims before it fails, as the machine's `MemAvailable` counts it free; the inactive part is what it reclaims first, the working set the kernel's own memory pressure and cAdvisor measure by. The tightest room along the path is the group's |
//!
//! | The processors' | the ticks every processor spent in each state, `/proc/stat`'s first line, and its processors, its `cpu<N>` lines, read at the two ends of a window the caller waits | The kernel counts time, and no event says that a processor stays idle: the share of the window the processors spent idle or waiting for input and output, times their number, is how many were idle. The load (`/proc/loadavg`) counts the tasks that want a processor, averaged over a minute that lags; a load of thousands was read at 41 % busy (2026-12-26) |
//!
//! The free memory is the less of the two. A group without a limit
//! (`max`), a group the file system does not show (a process in a
//! container without cgroupfs), and a machine of cgroup v1 alone bound
//! nothing: the machine's then holds. What is read is read under a root
//! the caller hands, as [`crate::inventory`] reads.

use std::path::Path;

use crate::inventory::{Unread, malformed, text};

/// Where the kernel says what memory the machine has free.
const MEMINFO: &str = "proc/meminfo";

/// The process's control groups, a line a hierarchy.
const OWN_GROUPS: &str = "proc/self/cgroup";

/// Where cgroup v2's hierarchy is mounted.
const GROUPS: &str = "sys/fs/cgroup";

/// Where the kernel counts the time every processor spent in each state.
const STAT: &str = "proc/stat";

/// The memory free under `root` -- the machine's or the process's group's,
/// the less of them -- in bytes.
///
/// # Errors
///
/// [`Unread`] where `/proc/meminfo` cannot be read or says no
/// `MemAvailable`, which every kernel since 3.14 writes; or where a group's
/// `memory.max` or `memory.current` says what the kernel does not write
/// there. A group whose files are not there is passed over.
pub fn memory(root: &Path) -> Result<u64, Unread> {
    let meminfo = root.join(MEMINFO);
    let said = text(&meminfo)?;
    let machine = available(&said).ok_or_else(|| malformed(&meminfo, &said))?;
    // No such file: no hierarchy, so no group's limit.
    let own = text(&root.join(OWN_GROUPS)).unwrap_or_default();
    let Some(group) = group(&own) else {
        return Ok(machine);
    };
    Ok(room(&root.join(GROUPS), group)?.map_or(machine, |room| room.min(machine)))
}

/// The tightest memory limit of the process's control group under `root`
/// and of every group above it, in bytes -- their `memory.max` -- or
/// `None` where none of them is limited, the process is in no group of
/// cgroup v2, or the hierarchy shows none of them: the memory a CI's jobs
/// are planned within, whatever of it they use already.
///
/// # Errors
///
/// [`Unread`] where a group's `memory.max` says what the kernel does not
/// write there.
pub fn limited(root: &Path) -> Result<Option<u64>, Unread> {
    let own = text(&root.join(OWN_GROUPS)).unwrap_or_default();
    let Some(group) = group(&own) else {
        return Ok(None);
    };
    tightest(&root.join(GROUPS), group, |_, limit| Ok(limit))
}

/// `MemAvailable` of the text of `/proc/meminfo`, in bytes: its line
/// `MemAvailable:` a number of kibibytes, ` kB`.
#[must_use]
pub fn available(meminfo: &str) -> Option<u64> {
    kibibytes(meminfo, "MemAvailable:")
}

/// `MemTotal` of the text of `/proc/meminfo`, the memory the machine has
/// in all, in bytes: its line `MemTotal:` a number of kibibytes, ` kB`.
#[must_use]
pub fn total(meminfo: &str) -> Option<u64> {
    kibibytes(meminfo, "MemTotal:")
}

/// The line of the text of `/proc/meminfo` that begins with `key`, its
/// value a number of kibibytes, ` kB`, in bytes.
fn kibibytes(meminfo: &str, key: &str) -> Option<u64> {
    meminfo.lines().find_map(|line| {
        let value = line.strip_prefix(key)?;
        value
            .trim_start_matches(' ')
            .strip_suffix(" kB")
            .and_then(decimal)?
            .checked_mul(1024)
    })
}

/// The ticks the processors spent, as `/proc/stat` counts them since the
/// machine's start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ticks {
    /// Every processor's ticks in every state but idle and the wait for
    /// input and output, added up.
    pub busy: u64,
    /// Every processor's ticks in every state, added up.
    pub all: u64,
    /// The processors counted: the lines `cpu<N>`.
    pub processors: u64,
}

/// The ticks the text of `/proc/stat` says: its first line, `cpu`, and its
/// user, nice, system, idle, input and output, interrupt, soft interrupt
/// and stolen time -- a guest's time is within the user's already -- and
/// a processor a line `cpu<N>`. None where the first line is not of that
/// form or names no processor.
#[must_use]
pub fn ticks(stat: &str) -> Option<Ticks> {
    let mut lines = stat.lines();
    let mut fields = lines.next()?.split(' ').filter(|field| !field.is_empty());
    if fields.next()? != "cpu" {
        return None;
    }
    let numbers: Vec<u64> = fields.take(8).map(decimal).collect::<Option<_>>()?;
    let [user, nice, system, idle, waiting, interrupt, soft, stolen] = numbers[..] else {
        return None;
    };
    let busy = [nice, system, interrupt, soft, stolen]
        .into_iter()
        .try_fold(user, u64::checked_add)?;
    let all = busy.checked_add(idle)?.checked_add(waiting)?;
    let processors = lines
        .filter(|line| {
            line.strip_prefix("cpu")
                .and_then(|rest| rest.split(' ').next())
                .is_some_and(|number| decimal(number).is_some())
        })
        .count();
    let processors = u64::try_from(processors).ok().filter(|count| *count > 0)?;
    Some(Ticks {
        busy,
        all,
        processors,
    })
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
    ticks(&said).ok_or_else(|| malformed(&path, &said))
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

/// The group of cgroup v2's hierarchy a text of `/proc/<pid>/cgroup` names,
/// its line `0::<path>` -- the path relative to the hierarchy's root, `/`
/// for the root itself -- where it names one that is a path down from the
/// root: none for a machine of cgroup v1 alone, and none for a path that
/// climbs (`..`), which only a group outside the process's namespace
/// reads as.
#[must_use]
pub fn group(cgroup: &str) -> Option<&str> {
    let path = cgroup.lines().find_map(|line| line.strip_prefix("0::"))?;
    let below = path.strip_prefix('/')?;
    below
        .split('/')
        .all(|part| part != ".." && part != ".")
        .then_some(below)
}

/// What a group's `memory.max` says: a number of bytes, or `max` for no
/// limit -- each ended by a newline, as the kernel writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    /// The group may use at most so many bytes.
    Bytes(u64),
    /// The group's use is not limited of itself.
    Unlimited,
}

/// The text of a group's `memory.max`, read: [`Limit`].
#[must_use]
pub fn limit(max: &str) -> Option<Limit> {
    let value = max.strip_suffix('\n')?;
    if value == "max" {
        return Some(Limit::Unlimited);
    }
    decimal(value).map(Limit::Bytes)
}

/// The text of a group's `memory.current`, the bytes it uses, read.
#[must_use]
pub fn current(said: &str) -> Option<u64> {
    said.strip_suffix('\n').and_then(decimal)
}

/// The page cache a group could give back first, `inactive_file` of the
/// text of its `memory.stat`, in bytes: its line `inactive_file <bytes>`.
#[must_use]
pub fn inactive_file(stat: &str) -> Option<u64> {
    stat.lines()
        .find_map(|line| line.strip_prefix("inactive_file "))
        .and_then(decimal)
}

/// A decimal number as the kernel writes one: digits alone, without a
/// sign, a leading zero only for zero itself.
fn decimal(text: &str) -> Option<u64> {
    let plain = !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    plain.then(|| text.parse().ok()).flatten()
}

/// The room of the group `group` in the hierarchy at `groups` and of every
/// group above it, the least of them: each limited group's limit less its
/// working set, what it uses but the page cache it could give back first;
/// nothing past its limit. `None` where no group on the path is limited, or
/// the hierarchy shows none of them.
///
/// # Errors
///
/// [`Unread`] for a group's file that is there and says what the kernel
/// does not write there.
fn room(groups: &Path, group: &str) -> Result<Option<u64>, Unread> {
    tightest(groups, group, |at, limit| {
        let used = at.join("memory.current");
        let using = text(&used)?;
        let using = current(&using).ok_or_else(|| malformed(&used, &using))?;
        let stat = at.join("memory.stat");
        let cache = text(&stat)?;
        let cache = inactive_file(&cache).ok_or_else(|| malformed(&stat, &cache))?;
        Ok(limit.saturating_sub(using.saturating_sub(cache)))
    })
}

/// The least of what `each` makes of every limited group on the path from
/// the group `group` of the hierarchy at `groups` up to its root -- each
/// group's directory and its limit, `memory.max` -- the one walk of the
/// path. `None` where no group on it is limited, or the hierarchy shows
/// none of them.
///
/// # Errors
///
/// [`Unread`] for a group's `memory.max` that says what the kernel does
/// not write there, and what `each` refuses.
fn tightest(
    groups: &Path,
    group: &str,
    mut each: impl FnMut(&Path, u64) -> Result<u64, Unread>,
) -> Result<Option<u64>, Unread> {
    let mut tightest: Option<u64> = None;
    let mut at = groups.join(group);
    loop {
        let max = at.join("memory.max");
        // The root has no `memory.max`, and a controller not enabled for a
        // group leaves it out: nothing limits there.
        if let Ok(said) = text(&max)
            && let Limit::Bytes(limit) = limit(&said).ok_or_else(|| malformed(&max, &said))?
        {
            let made = each(&at, limit)?;
            tightest = Some(tightest.map_or(made, |tightest| tightest.min(made)));
        }
        if at == groups || !at.pop() {
            return Ok(tightest);
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        Limit, Ticks, available, current, group, idle, idle_over, inactive_file, limit, limited,
        memory, processor_ticks, ticks, total,
    };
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

    /// A group's `memory.stat` of no page cache to give back, cut to the
    /// lines around the one read.
    const NO_CACHE: &str = "anon 3221225472\nfile 0\nactive_file 0\ninactive_file 0\n";

    /// A root of a machine's files: `/proc/meminfo`, the process's group
    /// and the hierarchy's files, each where given -- and beside each
    /// group's `memory.current` a `memory.stat` of no page cache, where none
    /// is given.
    fn rooted(meminfo: &str, own: Option<&str>, files: &[(&str, &str)]) -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir_all(root.path().join("proc/self")).expect("made");
        std::fs::write(root.path().join(super::MEMINFO), meminfo).expect("written");
        if let Some(own) = own {
            std::fs::write(root.path().join(super::OWN_GROUPS), own).expect("written");
        }
        for (path, said) in files {
            let path = root.path().join(super::GROUPS).join(path);
            let directory = path.parent().expect("a directory");
            std::fs::create_dir_all(directory).expect("made");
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
        assert_eq!(available(MEMINFO), Some(247_548_312 * 1024));
        // Not MemFree, which the page cache takes from.
        let root = rooted(MEMINFO, None, &[]);
        assert_eq!(memory(root.path()).ok(), Some(247_548_312 * 1024));
    }

    /// Verifies: REQ-TEST-852. Technique: partition. Oracle: specification.
    #[test]
    fn a_meminfo_without_mem_available_says_nothing_free() {
        for written in [
            "MemTotal: 1 kB\nMemFree: 1 kB\n",
            "MemAvailable: many kB\n",
            "MemAvailable: 12 MB\n",
            "MemAvailable: -1 kB\n",
            "MemAvailable: 012 kB\n",
            "MemAvailable: 18446744073709551615 kB\n",
        ] {
            assert_eq!(available(written), None, "{written:?}");
            let root = rooted(written, None, &[]);
            assert!(
                matches!(memory(root.path()), Err(Unread::Malformed { .. })),
                "{written:?}"
            );
        }
        let gone = tempfile::tempdir().expect("a directory of the test's own");
        assert!(matches!(memory(gone.path()), Err(Unread::File { .. })));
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
        let free = 247_548_312 * 1024;
        // A limit larger than the machine has free.
        let roomy = rooted(
            MEMINFO,
            Some("0::/big\n"),
            &[
                ("big/memory.max", "1099511627776\n"),
                ("big/memory.current", "0\n"),
            ],
        );
        assert_eq!(memory(roomy.path()).ok(), Some(free));
        for own in [
            // cgroup v1 alone: no `0::` line.
            "12:memory:/user.slice\n",
            // A group outside the process's namespace.
            "0::/../elsewhere\n",
            "0::relative\n",
            // The root itself, which has no limit file.
            "0::/\n",
            // A group the file system does not show.
            "0::/not/mounted/here\n",
        ] {
            let root = rooted(MEMINFO, Some(own), &[]);
            assert_eq!(memory(root.path()).ok(), Some(free), "{own:?}");
        }
    }

    /// Verifies: REQ-TEST-852. Technique: partition. Oracle: specification.
    #[test]
    fn a_group_s_file_that_says_what_the_kernel_does_not_write_is_refused() {
        for (max, used) in [("8 GiB\n", "0\n"), ("8589934592\n", "lots\n")] {
            let root = rooted(
                MEMINFO,
                Some("0::/odd\n"),
                &[("odd/memory.max", max), ("odd/memory.current", used)],
            );
            assert!(
                matches!(memory(root.path()), Err(Unread::Malformed { .. })),
                "{max:?} {used:?}"
            );
        }
        // A limit without its use beside it.
        let root = rooted(MEMINFO, Some("0::/odd\n"), &[("odd/memory.max", "1\n")]);
        assert!(matches!(memory(root.path()), Err(Unread::File { .. })));
        // A use without what of it is page cache, or a stat that says none.
        let root = rooted(
            MEMINFO,
            Some("0::/odd\n"),
            &[
                ("odd/memory.max", "1\n"),
                ("odd/memory.stat", "anon 1\nfile 0\n"),
                ("odd/memory.current", "0\n"),
            ],
        );
        assert!(matches!(memory(root.path()), Err(Unread::Malformed { .. })));
        let root = rooted(MEMINFO, Some("0::/odd\n"), &[("odd/memory.max", "1\n")]);
        std::fs::write(
            root.path().join(super::GROUPS).join("odd/memory.current"),
            "0\n",
        )
        .expect("written");
        assert!(matches!(memory(root.path()), Err(Unread::File { .. })));
    }

    /// Verifies: REQ-TEST-852. Technique: boundary. Oracle: specification
    /// -- the page cache a group could give back first is room, as the
    /// machine's `MemAvailable` counts it free; what it uses besides, none.
    #[test]
    fn a_group_s_page_cache_it_could_give_back_is_room() {
        // 8 GiB, 7 used, 4 of them inactive page cache: 5 free.
        let with = |inactive: &str| {
            rooted(
                MEMINFO,
                Some("0::/build\n"),
                &[
                    ("build/memory.max", "8589934592\n"),
                    (
                        "build/memory.stat",
                        &format!("anon 3221225472\nactive_file 0\ninactive_file {inactive}\n"),
                    ),
                    ("build/memory.current", "7516192768\n"),
                ],
            )
        };
        assert_eq!(memory(with("4294967296").path()).ok(), Some(5 << 30));
        assert_eq!(memory(with("0").path()).ok(), Some(1 << 30));
        // More said to be cache than is used: the whole limit, no more.
        assert_eq!(memory(with("9999999999").path()).ok(), Some(8 << 30));
        assert_eq!(inactive_file("inactive_file 12\n"), Some(12));
        assert_eq!(inactive_file("inactive_anon 12\nfile 3\n"), None);
        assert_eq!(inactive_file("inactive_file 012\n"), None);
    }

    /// Verifies: REQ-TEST-852. Technique: syntax. Oracle: specification.
    #[test]
    fn the_group_files_are_read_as_the_kernel_writes_them() {
        assert_eq!(limit("max\n"), Some(Limit::Unlimited));
        assert_eq!(limit("0\n"), Some(Limit::Bytes(0)));
        assert_eq!(limit("4096\n"), Some(Limit::Bytes(4096)));
        for written in ["max", "4096", "", "\n", "+1\n", "01\n", "max \n"] {
            assert_eq!(limit(written), None, "{written:?}");
        }
        assert_eq!(current("0\n"), Some(0));
        assert_eq!(current("max\n"), None);
        assert_eq!(group("1:name=systemd:/x\n0::/a/b\n"), Some("a/b"));
        assert_eq!(group("0::/\n"), Some(""));
        assert_eq!(group("0::/a/./b\n"), None);
        assert_eq!(group(""), None);
    }

    /// Verifies: REQ-TEST-852. Technique: partition. Oracle: specification.
    #[test]
    fn the_limit_a_ci_plans_within_is_the_tightest_along_the_path() {
        let own = Some("0::/user.slice/session.scope\n");
        let root = rooted(
            MEMINFO,
            own,
            &[
                ("user.slice/memory.max", "17179869184\n"),
                ("user.slice/session.scope/memory.max", "max\n"),
            ],
        );
        assert_eq!(limited(root.path()).ok(), Some(Some(16 << 30)));
        // The tighter below holds; what either uses does not count.
        std::fs::write(
            root.path()
                .join(super::GROUPS)
                .join("user.slice/session.scope/memory.max"),
            "8589934592\n",
        )
        .expect("written");
        assert_eq!(limited(root.path()).ok(), Some(Some(8 << 30)));
        for own in [
            None,
            Some("1:name=systemd:/\n"),
            Some("0::/elsewhere\n"),
            Some("0::/../x\n"),
        ] {
            let root = rooted(MEMINFO, own, &[]);
            assert_eq!(limited(root.path()).ok(), Some(None), "{own:?}");
        }
        let odd = rooted(MEMINFO, Some("0::/odd\n"), &[("odd/memory.max", "8 GiB\n")]);
        assert!(matches!(limited(odd.path()), Err(Unread::Malformed { .. })));
    }

    /// Verifies: REQ-TEST-852. Technique: partition. Oracle: specification.
    #[test]
    fn the_machine_s_whole_memory_is_its_total() {
        assert_eq!(total(MEMINFO), Some(263_943_036 * 1024));
        for written in ["MemFree: 1 kB\n", "MemTotal: 12 MB\n", "MemTotal: x kB\n"] {
            assert_eq!(total(written), None, "{written:?}");
        }
    }

    /// Verifies: REQ-TEST-852. Technique: syntax. Oracle: specification.
    #[test]
    fn the_processors_ticks_are_read_as_the_kernel_writes_them() {
        assert_eq!(
            ticks(STAT),
            Some(Ticks {
                busy: 4705 + 356 + 584 + 23,
                all: 4705 + 356 + 584 + 3699 + 23 + 23,
                processors: 2,
            })
        );
        for written in [
            "",
            "cpu0 1 2 3 4 5 6 7 8\n",
            "cpu  1 2 3\ncpu0 1 2 3\n",
            "cpu  1 2 3 4 5 6 7 x\ncpu0 1\n",
            "cpu  1 2 3 4 5 6 7 01\ncpu0 1\n",
            // No processor named.
            "cpu  1 2 3 4 5 6 7 8\nintr 1\n",
            "cpu  1 2 3 4 5 6 7 8\ncpux 1\n",
            // More than a count holds.
            "cpu  18446744073709551615 1 0 0 0 0 0 0\ncpu0 1\n",
            "cpu  18446744073709551615 0 0 1 0 0 0 0\ncpu0 1\n",
            "cpu  18446744073709551614 0 0 1 1 0 0 0\ncpu0 1\n",
        ] {
            assert_eq!(ticks(written), None, "{written:?}");
        }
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

        /// Verifies: REQ-TEST-852. Technique: property. Oracle: relation.
        ///
        /// A number of bytes the kernel writes reads back as itself, and
        /// a group's room is never more than its limit nor less than none.
        #[test]
        fn what_the_kernel_writes_reads_back(limit_bytes in any::<u64>(), using in any::<u64>()) {
            prop_assert_eq!(limit(&format!("{limit_bytes}\n")), Some(Limit::Bytes(limit_bytes)));
            prop_assert_eq!(current(&format!("{using}\n")), Some(using));
            let kibibytes = limit_bytes >> 10;
            prop_assert_eq!(
                available(&format!("MemAvailable:   {kibibytes} kB\n")),
                Some(kibibytes << 10)
            );
            let root = rooted(
                MEMINFO,
                Some("0::/g\n"),
                &[
                    ("g/memory.max", &format!("{limit_bytes}\n")),
                    ("g/memory.current", &format!("{using}\n")),
                ],
            );
            let free = memory(root.path()).expect("read");
            prop_assert_eq!(free, limit_bytes.saturating_sub(using).min(247_548_312 * 1024));
        }
    }
}
