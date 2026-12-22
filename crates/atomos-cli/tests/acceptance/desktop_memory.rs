// SPDX-License-Identifier: Apache-2.0

//! A desktop machine's memory, driven to its bounds (Q-229, measurement
//! 0193): the person's session -- the compositor and every app of the kit,
//! all running -- kept through a login that fills all it may hold, and
//! through a program of the session's own that grows past everything the
//! logins may hold together; and the machine's services touched by
//! neither.
//!
//! Everything the kernel says of the memory around each step is printed,
//! under lines that start [`READ`]: the machine's account, compressed swap,
//! pressure, and every control group the logins and the services are in --
//! what each holds and held at most, in swap too, what is kept for it, and
//! what the kernel did to it -- so that a run is read back, not only judged.
//!
//! The one reader of a desktop machine's memory (architecture review R10-2):
//! the desktop's budgets (`memory_budgets`, measurement 0186) read through
//! it too. For them it says, beside the control groups, the zones'
//! watermarks and the free pages on the processors' own lists, dm-bufio's
//! cache and the tmpfs mounts, the machine's render nodes, the compositor --
//! the main process of the session's unit -- and every process of the
//! logins and the person's session: its owner and control group, its
//! proportional set size, its threads, the DRM devices it holds with the
//! work their engines ran for it, and its largest mappings.

use std::path::Path;

use super::login::logged_in_as;

/// What starts every line that names a part of the readout.
pub(crate) const READ: &str = "READ memory";

/// What the readout prints of each control group, beside its `memory.stat`'s
/// lines of what it holds and what was taken from it.
const COUNTED: &str = "memory.current memory.peak memory.swap.current memory.swap.peak \
                       memory.min memory.low memory.max memory.swap.max memory.events";

/// Everything the kernel says of the memory now, as root reads it: printed
/// under `READ memory <when>`, and answered. Beside the control groups,
/// [`KERNEL`]'s lines, [`RENDER_NODES`]'s, and every process of the logins
/// and the person's session as [`PROCESS`] says it.
pub(crate) fn readout(port: u16, root: &Path, when: &str) -> String {
    let script = format!(
        "for f in /proc/meminfo /proc/pressure/memory /sys/block/zram0/mm_stat; do echo \"== $f\"; \
         cat \"$f\"; done; cd /sys/fs/cgroup || exit 1; for g in system.slice user.slice \
         user.slice/user-*.slice user.slice/user-*.slice/session-*.scope \
         user.slice/user-*.slice/user@*.service user.slice/user-*.slice/user@*.service/*.slice \
         system.slice/*.service system.slice/*.slice system.slice/*.slice/*.service; do [ -d \"$g\" ] || continue; printf '== %s' \"$g\"; for f in \
         {COUNTED}; do printf ' %s=' \"${{f#memory.}}\"; tr '\\n ' ',:' < \"$g/$f\"; done; echo; \
         grep -E '^(anon|file|shmem|kernel|swapcached|pgscan|pgsteal|pgmajfault)(_[a-z]+)? ' \
         \"$g/memory.stat\" | tr '\\n' ' '; echo; done\n{KERNEL}{RENDER_NODES}\n{PROCESS}{PROCESSES}"
    );
    let (ran, said) = logged_in_as("root", port, root, &script);
    assert!(ran, "the memory could not be read ({when}): {said}");
    for line in said.lines() {
        println!("{READ} {when}: {line}");
    }
    said
}

/// The lines of the kernel's own that the control groups do not say: how
/// much it keeps free (`min_free_kbytes`, which transparent huge pages
/// raise, and each zone's watermarks), the free pages on the processors'
/// own lists -- which `MemAvailable` counts as used -- dm-bufio's cache of
/// dm-verity's hash blocks, on no list and in no counter of `meminfo`, and
/// what each tmpfs mount holds.
const KERNEL: &str = "echo \"min_free_kbytes $(cat /proc/sys/vm/min_free_kbytes)\"
echo \"transparent-hugepages $(cat /sys/kernel/mm/transparent_hugepage/enabled)\"
grep -E '^Node|^ +(min|low|high|managed) ' /proc/zoneinfo | tr -s ' ' | sed 's/^/zone /'
awk '/^ +count: /{c+=$2} END{print \"processors-free-pages\", c}' /proc/zoneinfo
echo \"dm-bufio $(cat /sys/module/dm_bufio/parameters/current_allocated_bytes 2>/dev/null || echo 0)\"
df -k -t tmpfs --output=used,target | tail -n +2 | sed 's/^/tmpfs /'
";

/// The line of each render node of the machine and its driver.
const RENDER_NODES: &str = "for n in /sys/class/drm/renderD*; do [ -e \"$n\" ] && \
     echo \"render-node ${n##*/} $(basename \"$(readlink -f $n/device/driver)\")\"; done; true";

/// The shell function that says what [`Process`] reads, of the process
/// `$1`: one line each, every line starting with a word and the process.
const PROCESS: &str = r#"said() {
  p=$1
  echo "process $p $(cat /proc/$p/comm 2>/dev/null)"
  echo "owner $p $(stat -c %u /proc/$p 2>/dev/null)"
  echo "cgroup $p $(cut -d: -f3 /proc/$p/cgroup 2>/dev/null)"
  grep -E '^(Rss|Pss|Pss_Anon|Pss_File|Pss_Shmem|Private_Dirty|Swap|SwapPss):' /proc/$p/smaps_rollup 2>/dev/null | tr -s ' ' | sed "s/^/rollup $p /"
  echo "threads $p $(for t in /proc/$p/task/*; do cat $t/comm; done 2>/dev/null | sort | tr '\n' ' ')"
  for f in /proc/$p/fd/*; do
    case "$(readlink $f 2>/dev/null)" in /dev/dri/*)
      echo "drm $p $(readlink $f) $(awk '/^drm-driver:/{d=$2} /^drm-(engine|cycles)-[a-z0-9-]+:/{w+=$2} END{if(d=="")d="unnamed"; print d, w+0}' /proc/$p/fdinfo/${f##*/})";;
    esac
  done
  awk '/^[0-9a-f]+-[0-9a-f]+ /{n=$6; if(n=="")n="[anonymous]"} /^Pss:/{s[n]+=$2} END{for(n in s) print s[n], n}' /proc/$p/smaps 2>/dev/null | sort -rn | head -12 | sed "s/^/mapping $p /"
}
"#;

/// The compositor -- the main process of the session's unit, which PAM
/// moves into the person's login session -- and every process of the
/// logins and the person's session, said by [`PROCESS`].
const PROCESSES: &str = "echo \"compositor $(systemctl show -p MainPID --value atomos-desktop.service)\"
for p in $(find /sys/fs/cgroup/user.slice -name cgroup.procs -exec cat {} + | sort -un); do said $p; done; true";

/// What the readout says of a process, by [`PROCESS`]'s lines: its memory,
/// its threads, the DRM devices it holds and the work their engines ran for
/// it.
#[derive(Debug, Default)]
pub(crate) struct Process {
    /// Its number.
    pub(crate) pid: String,
    /// Its name, as the kernel cuts it to 15 bytes; empty where the process
    /// ended before it was read.
    pub(crate) name: String,
    /// The user it runs as, by number; empty where it was not read.
    pub(crate) owner: String,
    /// Its control group, from the hierarchy's root: the path of its unit
    /// or its login's scope; empty where it was not read.
    pub(crate) cgroup: String,
    /// Its proportional set size, in KiB; `None` where it was not read.
    pub(crate) pss: Option<u64>,
    /// Its threads, by name.
    pub(crate) threads: Vec<String>,
    /// The drivers of the DRM devices it holds open, each with the work
    /// their engines ran for it: nanoseconds or cycles, as the driver
    /// counts, summed over its engines. A driver that says nothing of its
    /// descriptors in `fdinfo` -- bochs-drm, a display's alone -- is
    /// `unnamed`, with no work.
    pub(crate) devices: Vec<(String, u64)>,
}

/// The processes a readout says, in the order said.
pub(crate) fn processes(said: &str) -> Vec<Process> {
    let mut all: Vec<Process> = Vec::new();
    for line in said.lines() {
        let mut words = line.split_whitespace();
        let (Some(kind), Some(pid)) = (words.next(), words.next()) else {
            continue;
        };
        if kind == "process" {
            all.push(Process {
                pid: pid.to_owned(),
                name: words.collect::<Vec<_>>().join(" "),
                ..Process::default()
            });
            continue;
        }
        let Some(process) = all.iter_mut().rev().find(|process| process.pid == pid) else {
            continue;
        };
        match kind {
            "owner" => process.owner = words.collect(),
            "cgroup" => process.cgroup = words.collect(),
            "rollup" if words.next() == Some("Pss:") => {
                process.pss = Some(
                    words
                        .next()
                        .and_then(|kib| kib.parse().ok())
                        .unwrap_or_else(|| panic!("a proportional set size unread: {line:?}")),
                );
            }
            "threads" => process.threads = words.map(str::to_owned).collect(),
            "drm" => {
                let (Some(_node), Some(driver), Some(work)) =
                    (words.next(), words.next(), words.next())
                else {
                    panic!("a DRM descriptor unread: {line:?}");
                };
                let work = work
                    .parse()
                    .unwrap_or_else(|_| panic!("a DRM descriptor's work unread: {line:?}"));
                process.devices.push((driver.to_owned(), work));
            }
            _ => {}
        }
    }
    all
}

/// A value of `/proc/meminfo` in a readout, in KiB.
pub(crate) fn meminfo(said: &str, field: &str) -> u64 {
    said.lines()
        .find_map(|line| line.strip_prefix(&format!("{field}:")))
        .and_then(|value| value.split_whitespace().next()?.parse().ok())
        .unwrap_or_else(|| panic!("/proc/meminfo's {field} unread:\n{said}"))
}

/// The compositor's process in a readout: the main process of the
/// session's unit.
pub(crate) fn compositor(said: &str) -> &str {
    said.lines()
        .find_map(|line| line.strip_prefix("compositor "))
        .filter(|pid| !pid.is_empty() && *pid != "0")
        .unwrap_or_else(|| panic!("the session unit's main process unread:\n{said}"))
}
