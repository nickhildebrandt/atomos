// SPDX-License-Identifier: Apache-2.0

//! The memory of a machine with a desktop session, driven to its bounds (Q-229,
//! measurement 0193): the person's session -- the compositor and every app of
//! the kit, each opened as a launcher opens it, all running -- kept through a
//! login that fills all it may hold, and through a program of the session's
//! own that grows past everything the logins may hold together; and the
//! machine's services touched by neither.
//!
//! Everything the kernel says of the memory around each step is printed,
//! under lines that start [`READ`]: the machine's account, compressed swap,
//! pressure, and every control group the logins and the services are in,
//! the layers' slices and the test daemon's beside them --
//! its id, what it holds and held at most, in swap too, what is kept for it,
//! and what the kernel did to it -- so that a run is read back, not only
//! judged; and two readouts are compared only of one control group, its id
//! the same in both.
//!
//! The one reader of a desktop machine's memory (architecture review R10-2):
//! the desktop's budgets (`memory_budgets`, measurement 0186) read through
//! it too. For them it says, beside the control groups, the zones'
//! watermarks and the free pages on the processors' own lists, dm-bufio's
//! cache and the tmpfs mounts, the machine's render nodes, the compositor --
//! the main process of the session's unit -- and every process of the
//! logins and the person's session: its owner and control group, its
//! proportional set size, its threads, the DRM devices it holds with the
//! work their engines ran for it, and its largest mappings; and every
//! process of the machine's proportional set size, for the owner's measure
//! of an idle desktop ([`EVERY`], measurement 0389).

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_config::layers::Layer;
use atomos_config::memory::Shares;
use atomos_hardware_harness::claims::{gpu, memory};
use atomos_testkit::qemu::{Machine, PoweredOn, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::{it_handed_over, tail};
use super::console_lines::line_said_after;
use super::desktop::{
    DesktopMachine, app_identifiers, as_ada, every_app_stopped, first_screen_that, quoted, settled,
    unit_property,
};
use super::desktop_apps::every_app_opened;
use super::login::{Anew, HeldLogin, logged_in, logged_in_anew, logged_in_as, output_as};

/// What starts every line that names a part of the readout.
pub(crate) const READ: &str = "READ memory";

/// The program of the person's session that grows past what every login may
/// hold, as a unit of her service manager's: what it reads it holds, and of
/// what does not compress -- `tail` keeps the one line it is given whole,
/// which has no end.
const HOG: &str = "atomos-memory-hog.service";

/// The program of a second account's own service manager -- root's, which
/// the machine's other login is -- in pieces each smaller than an app of the
/// person's session is apt to be killed for, together past the account's
/// own bound: each what it reads it holds, until it is stopped.
const ACCOUNT_HOG: &str = "atomos-account-hog.service";

/// The second account's slice, root's, as the readout names it.
const ACCOUNT: &str = "user.slice/user-0.slice";

/// The control groups beside the logins' and the services' that hold memory
/// of the machine's, which the readout says first (decision 0152): the
/// base's slice and its layers, the workload's and each of its services --
/// the attack round's among them, while one runs -- and the test daemon's
/// slice, the claims' own. Without them a readout's account leaves out
/// what pressed the logins: the attack round's memory bomb, in the
/// workload's slice, pressed ada's apps into swap before the first readout
/// (startpressure, 2026-12-25).
const LAYERS: &str = "base.slice base.slice/*.slice workload.slice workload.slice/*.service \
                      atomos-test.slice";

/// What the readout prints of each control group, beside its `memory.stat`'s
/// lines of what it holds and what was taken from it.
const COUNTED: &str = "memory.current memory.peak memory.swap.current memory.swap.peak \
                       memory.min memory.low memory.max memory.swap.max memory.events";

/// Everything the kernel says of the memory now, as root reads it: printed
/// under `READ memory <when>`, and answered. Beside the control groups,
/// the kernel's count of its kills out of memory (`oom_kill`,
/// [`killed_between`]), the number of its last record (`kmsg`,
/// [`last_record`]), [`KERNEL`]'s lines, [`RENDER_NODES`]'s, the compositor's process
/// ([`COMPOSITOR_PROCESS`]), and every process of the logins and the
/// person's session as [`PROCESS`] says it.
pub(crate) fn readout(port: u16, root: &Path, when: &str) -> String {
    let script = format!(
        "for f in /proc/meminfo /proc/pressure/memory /sys/block/zram0/mm_stat; do echo \"== $f\"; \
         cat \"$f\"; done; grep '^oom_kill ' /proc/vmstat; echo \"kmsg $({RECORDS} | tail -n 1 | cut -d, -f2)\"; cd /sys/fs/cgroup || exit 1; for g in {LAYERS} system.slice user.slice \
         user.slice/user-*.slice user.slice/user-*.slice/session-*.scope \
         user.slice/user-*.slice/*.service user.slice/user-*.slice/user@*.service/*.slice \
         system.slice/*.service system.slice/*.slice system.slice/*.slice/*.service; do [ -d \"$g\" ] || continue; printf '== %s id=%s' \"$g\" \"$(stat -c %i \"$g\")\"; for f in \
         {COUNTED}; do printf ' %s=' \"${{f#memory.}}\"; tr '\\n ' ',:' < \"$g/$f\"; done; echo; \
         grep -E '^(anon|file|shmem|kernel|swapcached|pgscan|pgsteal|pgmajfault)(_[a-z]+)? ' \
         \"$g/memory.stat\" | tr '\\n' ' '; echo; done\n{KERNEL}{RENDER_NODES}\n{PROCESS}echo \"compositor $({COMPOSITOR_PROCESS})\"\n{PROCESSES}\n{EVERY}"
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
grep -E '^Node|^ +(min|low|high|managed) ' /proc/zoneinfo | tr -s ' ' | sed 's/^/zone /'
awk '/^ +count: /{c+=$2} END{print \"processors-free-pages\", c}' /proc/zoneinfo
echo \"dm-bufio $(cat /sys/module/dm_bufio/parameters/current_allocated_bytes 2>/dev/null || echo 0)\"
df -k -t tmpfs --output=used,target | tail -n +2 | sed 's/^/tmpfs /'
";

/// The line of each render node of the machine and its driver, and of
/// each card node and its driver (`card-node`), its connectors left out;
/// and whether a virtio GPU draws in 3D, as the kernel's virtio-gpu said
/// its features at its start (`virtio-gpu +virgl`, or `-virgl` for a card
/// without 3D, which makes a render node all the same).
const RENDER_NODES: &str = "for n in /sys/class/drm/renderD*; do [ -e \"$n\" ] && \
     echo \"render-node ${n##*/} $(basename \"$(readlink -f $n/device/driver)\")\"; done; \
     for n in /sys/class/drm/card*; do case ${n##*/} in *-*) ;; *) [ -e \"$n/device\" ] && \
     echo \"card-node ${n##*/} $(basename \"$(readlink -f $n/device/driver)\")\";; esac; done; \
     echo \"virtio-gpu $(journalctl -k -b -o cat | grep -m 1 -o -E '[-+]virgl ')\"; \
     true";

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
      echo "drm $p $(readlink $f) $(tr '\n' ';' 2>/dev/null < /proc/$p/fdinfo/${f##*/})";;
    esac
  done
  awk '/^[0-9a-f]+-[0-9a-f]+ /{n=$6; if(n=="")n="[anonymous]"} /^Pss:/{s[n]+=$2} END{for(n in s) print s[n], n}' /proc/$p/smaps 2>/dev/null | sort -rn | head -12 | sed "s/^/mapping $p /"
}
"#;

/// The command that says the compositor's process: the main process of the
/// session's unit, which PAM moves into the person's login session.
const COMPOSITOR_PROCESS: &str = "systemctl show -p MainPID --value atomos-desktop.service";

/// Every process of the logins and the person's session, said by
/// [`PROCESS`].
const PROCESSES: &str = "for p in $(find /sys/fs/cgroup/user.slice -name cgroup.procs -exec cat {} + | sort -un); do said $p; done; true";

/// The kernel's transparent huge pages -- their setting, their defrag's
/// and khugepaged's `max_ptes_none`, a line, and the `thp_` counters of
/// `/proc/vmstat`, a line -- and every process of the machine that maps
/// memory, a line each: `every`, its number, its owner (said for the
/// reader, not accounted), its control group, and five fields of its
/// `smaps_rollup` as `Field:kB`, always these and in this order, whatever
/// order the kernel writes them in -- its proportional set size (`Pss`),
/// the parts of it (`Pss_Anon`, `Pss_File`, `Pss_Shmem`) and its anonymous
/// memory in transparent huge pages (`AnonHugePages`), a field the kernel
/// did not write left with no size --, and its name last, which may hold
/// spaces and is any bytes its process chose: each line break in it is
/// written `\n`, so that no name writes a line of its own, and the line
/// is written by `printf`'s `%s`, which, unlike some shells' `echo`, turns
/// no `\n` back into a line break. The owner's
/// measure of an idle desktop reads these lines -- GNOME's machine was read
/// by them (measurement 0389) -- and [`every_process`] gives them to the
/// hardware harness's [`account`](memory::account).
pub(crate) const EVERY: &str = r#"echo "transparent-hugepages $(cat /sys/kernel/mm/transparent_hugepage/enabled) defrag $(cat /sys/kernel/mm/transparent_hugepage/defrag) max_ptes_none $(cat /sys/kernel/mm/transparent_hugepage/khugepaged/max_ptes_none)"
grep -E '^thp_' /proc/vmstat | tr '\n' ' '; echo
for d in /proc/[0-9]*; do p=${d#/proc/}; s=$(awk '/^(Pss(_Anon|_File|_Shmem)?|AnonHugePages):/{v[$1]=$2} END{if ("Pss:" in v) printf " Pss:%s Pss_Anon:%s Pss_File:%s Pss_Shmem:%s AnonHugePages:%s", v["Pss:"], v["Pss_Anon:"], v["Pss_File:"], v["Pss_Shmem:"], v["AnonHugePages:"]}' $d/smaps_rollup 2>/dev/null); [ -n "$s" ] && printf '%s\n' "every $p $(stat -c %u $d 2>/dev/null) $(cut -d: -f3- $d/cgroup 2>/dev/null)$s $(awk 'NR>1{printf "\\n"} {printf "%s", $0}' $d/comm 2>/dev/null)"; done; true"#;

/// The fields of [`EVERY`]'s lines, in their order.
const ROLLUP_FIELDS: [&str; 5] = ["Pss", "Pss_Anon", "Pss_File", "Pss_Shmem", "AnonHugePages"];

/// Every process [`EVERY`]'s lines say, its `smaps_rollup` read by the
/// hardware harness's one reader of it ([`memory::read`]), each field taken
/// at its place ([`ROLLUP_FIELDS`]), so that no name, whatever it holds,
/// is read as a field; the name is kept as [`EVERY`] writes it. A line
/// whose fields are not in their places, or do not read, is refused,
/// saying the line.
pub(crate) fn every_process(said: &str) -> Vec<memory::Process> {
    said.lines()
        .filter_map(|line| line.strip_prefix("every "))
        .map(|line| {
            let mut words = line.split(' ');
            let (Some(pid), Some(_owner), Some(cgroup)) =
                (words.next(), words.next(), words.next())
            else {
                panic!("a process's line unread: {line:?}");
            };
            let mut rollup = String::new();
            for field in ROLLUP_FIELDS {
                let Some(kib) = words
                    .next()
                    .and_then(|word| word.strip_prefix(field)?.strip_prefix(':'))
                else {
                    panic!("a process's line unread: {field} not in its place: {line:?}");
                };
                let _ = writeln!(rollup, "{field}: {kib} kB");
            }
            memory::Process {
                pid: pid
                    .parse()
                    .unwrap_or_else(|_| panic!("a process's number unread: {line:?}")),
                name: words.collect::<Vec<_>>().join(" "),
                cgroup: cgroup.to_owned(),
                rollup: memory::read(&rollup).ok().flatten().unwrap_or_else(|| {
                    panic!("a process's proportional set size unread: {line:?}")
                }),
            }
        })
        .collect()
}

/// What the readout says of a process, by [`PROCESS`]'s lines: its memory,
/// its threads, and the DRM devices it holds.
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
    /// The DRM devices it holds open, one for each descriptor.
    pub(crate) devices: Vec<Device>,
}

/// A DRM device a process holds open, as its descriptor's `fdinfo` says,
/// read by the one reader of `drm-usage-stats`
/// ([`gpu::read`]).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Device {
    /// Its node, as the descriptor's link names it: `/dev/dri/renderD128`.
    pub(crate) node: String,
    /// Its driver; [`UNNAMED`] where the `fdinfo` names none: a driver
    /// that keeps no statistics, as a display's alone may, or virtio-gpu's,
    /// which says none of its descriptors.
    pub(crate) driver: String,
    /// The work its render engine ran for the process, in nanoseconds or
    /// cycles as the driver counts ([`gpu::render`]); `None` where the
    /// driver's render engine is not known, or it keeps no statistics.
    pub(crate) render: Option<u64>,
}

/// The driver of a DRM device whose `fdinfo` names none.
pub(crate) const UNNAMED: &str = "unnamed";

/// The device a descriptor's `fdinfo` says, given as the readout's line
/// says it, its lines parted by `;`: `None` where the descriptor was
/// closed before it was read, which leaves it empty. `line` is the
/// readout's line, for a failure's message.
fn device(node: &str, fdinfo: &str, line: &str) -> Option<Device> {
    if fdinfo.trim().is_empty() {
        return None;
    }
    let node = node.to_owned();
    match gpu::read(&fdinfo.replace(';', "\n")) {
        Ok(client) => Some(Device {
            node,
            render: gpu::render(&client).map(|(_, work)| work),
            driver: client.driver,
        }),
        Err(gpu::Error::NoDriver) => Some(Device {
            node,
            driver: UNNAMED.to_owned(),
            render: None,
        }),
        Err(error) => panic!(
            "a DRM descriptor unread ({}): {line:?}",
            atomos_error::said(&error)
        ),
    }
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
                // `drm <pid> <node> <fdinfo>`: the fdinfo's own lines hold
                // spaces and tabs.
                let mut parts = line.splitn(4, ' ').skip(2);
                let (node, fdinfo) = (
                    parts.next().unwrap_or_default(),
                    parts.next().unwrap_or_default(),
                );
                process.devices.extend(device(node, fdinfo, line));
            }
            _ => {}
        }
    }
    all
}

/// A size of `/proc/meminfo` in a readout, in KiB: the lines after its
/// heading up to the next, read by the one parser of the file.
pub(crate) fn meminfo(said: &str, field: &str) -> u64 {
    let written = said
        .lines()
        .skip_while(|line| *line != "== /proc/meminfo")
        .skip(1)
        .take_while(|line| !line.starts_with("== "))
        .collect::<Vec<_>>()
        .join("\n");
    let meminfo =
        atomos_syscall_process::meminfo::read(written.as_bytes()).unwrap_or_else(|error| {
            panic!(
                "/proc/meminfo unread: {}:\n{said}",
                atomos_error::said(&error)
            )
        });
    meminfo.bytes(field).map_or_else(
        || panic!("/proc/meminfo says no size {field}:\n{said}"),
        |bytes| bytes / 1024,
    )
}

/// The compositor's process in a readout: the main process of the
/// session's unit.
pub(crate) fn compositor(said: &str) -> &str {
    said.lines()
        .find_map(|line| line.strip_prefix("compositor "))
        .filter(|pid| !pid.is_empty() && *pid != "0")
        .unwrap_or_else(|| panic!("the session unit's main process unread:\n{said}"))
}

/// The readout's line for control group `group`.
fn cgroup_line<'a>(readout: &'a str, group: &str) -> &'a str {
    readout
        .lines()
        .find(|line| line.starts_with(&format!("== {group} ")))
        .unwrap_or_else(|| panic!("no {group} in the readout:\n{readout}"))
}

/// The number in the readout's line for control group `group`, after
/// `name=`: `memory.peak`'s as `peak`.
pub(crate) fn cgroup_number(readout: &str, group: &str, name: &str) -> u64 {
    let line = cgroup_line(readout, group);
    line.split_whitespace()
        .find_map(|field| field.strip_prefix(&format!("{name}=")))
        .map(|value| value.trim_end_matches(','))
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| panic!("no {name} of {group}: {line}"))
}

/// The count of `event` in `memory.events` of control group `group`, which
/// the readout writes `low:0,high:0,...`.
pub(crate) fn event(readout: &str, group: &str, event: &str) -> u64 {
    let line = cgroup_line(readout, group);
    let events = line
        .split_whitespace()
        .find_map(|field| field.strip_prefix("events="))
        .unwrap_or_else(|| panic!("no events of {group}: {line}"));
    events
        .split(',')
        .find_map(|pair| pair.strip_prefix(&format!("{event}:")))
        .and_then(|count| count.parse().ok())
        .unwrap_or_else(|| panic!("no {event} among {events}"))
}

/// Control group `group`, the same one in readouts `before` and `after`: by
/// its `id`, the inode number the kernel gives a control group for its life
/// alone. One removed and made anew between them -- an account's slice,
/// which logind removes once the account's last login ended -- begins its
/// counters again, and its two readouts would compare two groups.
fn one_group(before: &str, after: &str, group: &str) {
    let (was, is) = (
        cgroup_number(before, group, "id"),
        cgroup_number(after, group, "id"),
    );
    assert_eq!(
        was, is,
        "{group} was removed and made anew between the readouts (id {was}, then {is}): its \
         counters began again and say nothing of what happened between them"
    );
}

/// The count of `event` of control group `group` in readouts `before` and
/// `after`, of the one group ([`one_group`]).
pub(crate) fn events_between(before: &str, after: &str, group: &str, name: &str) -> (u64, u64) {
    one_group(before, after, group);
    (event(before, group, name), event(after, group, name))
}

/// [`cgroup_number`] of control group `group` in readouts `before` and
/// `after`, of the one group ([`one_group`]).
fn numbers_between(before: &str, after: &str, group: &str, name: &str) -> (u64, u64) {
    one_group(before, after, group);
    (
        cgroup_number(before, group, name),
        cgroup_number(after, group, name),
    )
}

/// Who the person's session is: the compositor's process, which the
/// session's unit names, each part's of the shell and each app's, which
/// their own units do -- each weighed for memory as its place says, the
/// session's own below the apps.
fn the_session_s_processes(port: u16, key: &Path, root: &Path, units: &[String]) -> Vec<String> {
    let (ran, compositor) = logged_in_as("root", port, root, COMPOSITOR_PROCESS);
    assert!(
        ran,
        "the compositor's process could not be read: {compositor}"
    );
    let apps = as_ada(
        port,
        key,
        &format!("systemctl --user show --value -p MainPID {}", quoted(units)),
        "the apps' processes could not be read",
    );
    // systemctl parts each unit's from the next by an empty line.
    let pids: Vec<&str> = apps.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(pids.len(), units.len(), "{units:?}: {apps}");
    let mut out = vec![format!("compositor {}", compositor.trim())];
    // The shell's parts, each a unit of the system's of her session slice.
    let parts: Vec<String> = atomos_programs::SHELL_PARTS
        .iter()
        .map(|part| atomos_peer::unit::session_part(atomos_programs::SHELL.name, part))
        .collect();
    let (ran, shell) = logged_in_as(
        "root",
        port,
        root,
        &format!("systemctl show --value -p MainPID {}", parts.join(" ")),
    );
    assert!(ran, "the shell's processes could not be read: {shell}");
    let shell: Vec<&str> = shell.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(shell.len(), parts.len(), "{parts:?}: {shell:?}");
    out.extend(
        parts
            .iter()
            .zip(shell)
            .map(|(unit, pid)| format!("{unit} {pid}")),
    );
    let session = out.len();
    out.extend(
        units
            .iter()
            .zip(pids)
            .map(|(unit, pid)| format!("{unit} {pid}")),
    );
    for each in &out {
        assert!(
            !each.ends_with(" 0") && !each.ends_with(' '),
            "a process of the person's session is not running: {out:?}"
        );
    }
    // Under her account's bound an app falls before the session it runs in
    // (the coordinator's ruling of 2026-12-24): the
    // compositor and the shell's parts are weighed at 0, each app at the
    // 200 her service manager gives it.
    let pids: Vec<&str> = out
        .iter()
        .filter_map(|each| each.rsplit(' ').next())
        .collect();
    let (ran, weights) = logged_in_as(
        "root",
        port,
        root,
        &format!(
            "for pid in {}; do cat /proc/$pid/oom_score_adj; done",
            pids.join(" ")
        ),
    );
    assert!(ran, "the session's weights could not be read: {weights}");
    let weights: Vec<&str> = weights.lines().collect();
    println!("READ memory the session's processes and their weights: {out:?} {weights:?}");
    assert_eq!(weights.len(), out.len(), "{out:?}: {weights:?}");
    for (at, weight) in weights.iter().enumerate() {
        let wanted = if at < session { "0" } else { "200" };
        assert_eq!(*weight, wanted, "{}: {weights:?}", out[at]);
    }
    out
}

/// How many processes the kernel killed out of memory between readouts
/// `before` and `after` ([`readout`]): its own count of every process it
/// killed since it booted, `/proc/vmstat`'s `oom_kill` (`mm/oom_kill.c`,
/// `__oom_kill_process`), which it counts as it kills each, right before it
/// records the kill's line.
fn killed_between(before: &str, after: &str) -> usize {
    let counted = |readout: &str| -> usize {
        readout
            .lines()
            .find_map(|line| line.strip_prefix("oom_kill "))
            .and_then(|count| count.trim().parse().ok())
            .unwrap_or_else(|| panic!("no count of the kernel's kills in the readout:\n{readout}"))
    };
    counted(after) - counted(before)
}

/// The kernel's records in its ring buffer, as root reads them from
/// `/dev/kmsg` without waiting for more, one a read: `<priority>,<sequence
/// number>,<time>,<flags>;<text>` (`Documentation/ABI/testing/dev-kmsg`),
/// each record's dictionary lines, which begin with a space, left out. The
/// kernel stores each line whole as it is said, before the console prints
/// it, so no other writer's output stands inside one.
const RECORDS: &str = "dd if=/dev/kmsg iflag=nonblock bs=8192 2>/dev/null | grep -v '^ '";

/// The sequence number of the last record of the kernel's the readout
/// `readout` ([`readout`]) saw in its ring buffer.
fn last_record(readout: &str) -> u64 {
    readout
        .lines()
        .find_map(|line| line.strip_prefix("kmsg "))
        .and_then(|number| number.trim().parse().ok())
        .unwrap_or_else(|| panic!("no record of the kernel's in the readout:\n{readout}"))
}

/// What the kernel's records `records` ([`RECORDS`]) after the record
/// numbered `last` say of its kills out of memory: how many processes it
/// said it killed (`Killed process`, one for each, the victim and each of
/// its group's that went with it) and its accounts (its `oom-kill:` lines,
/// one for each time it chose a victim, `dump_oom_summary`).
///
/// # Errors
///
/// Where the ring buffer no longer holds the record after `last` --
/// overwritten since -- or a line is no record of the kernel's form.
fn kills_after(records: &str, last: u64) -> Result<(usize, Vec<String>), String> {
    let mut first = None;
    let (mut killed, mut accounts) = (0, Vec::new());
    for record in records.lines() {
        let number = record
            .split_once(';')
            .and_then(|(head, text)| Some((head.split(',').nth(1)?.parse::<u64>().ok()?, text)));
        let Some((number, text)) = number else {
            return Err(format!("no record of the kernel's: {record:?}"));
        };
        first.get_or_insert(number);
        if number <= last {
            continue;
        }
        killed += usize::from(text.contains(KILLED));
        if text.contains("oom-kill:") {
            accounts.push(text.to_owned());
        }
    }
    match first {
        Some(first) if first > last.saturating_add(1) => Err(format!(
            "the kernel's ring buffer begins at its record {first}, and the readout before saw \
             up to {last}: the records between were overwritten"
        )),
        _ => Ok((killed, accounts)),
    }
}

/// The kernel's accounts of what it killed out of memory between readouts
/// `before` and `after` ([`readout`]), read as root over the SSH port
/// `port` with the key `root` from its own records ([`RECORDS`],
/// [`kills_after`]), never from the serial console, whose lines other
/// writers' output may stand inside. Each process the kernel counted
/// ([`killed_between`]) has its line there by then: it records the line as
/// it kills, before the readout after reads its count.
///
/// # Panics
///
/// Where the records cannot be read, the ring buffer lost those after
/// `before`, or they say fewer kills than the kernel counted: saying how
/// many, and its accounts.
pub(crate) fn kills_between(port: u16, root: &Path, before: &str, after: &str) -> Vec<String> {
    let counted = killed_between(before, after);
    let (ran, records) = logged_in_as("root", port, root, RECORDS);
    assert!(ran, "the kernel's records could not be read: {records}");
    let (killed, accounts) =
        kills_after(&records, last_record(before)).unwrap_or_else(|why| panic!("{why}"));
    assert!(
        killed >= counted,
        "the kernel counted {counted} processes killed out of memory, and its records say \
         {killed} of them:\n{}",
        accounts.join("\n")
    );
    accounts
}

/// What the kernel says of each process it killed out of memory
/// (`__oom_kill_process`): `<why>: Killed process <pid> (<name>) ...`.
const KILLED: &str = ": Killed process ";

/// The memory of a machine with a desktop session after its session's work --
/// hostile clients, every app drawn, an alarm, two apps arranged: read out
/// under `READ memory <when>`, the pressure included, and no process killed for
/// its memory, neither by the kernel's account on the console nor by any
/// control group of the logins' or the services' (Q-229, measurement 0193).
pub(crate) fn nothing_was_killed_for_memory(machine: &Machine, port: u16, root: &Path, when: &str) {
    let read = readout(port, root, when);
    let kills: Vec<String> = plain(&machine.said())
        .lines()
        .filter(|line| line.contains("oom-kill:"))
        .map(str::to_owned)
        .collect();
    assert!(
        kills.is_empty(),
        "the kernel killed for memory ({when}):\n{}",
        kills.join("\n")
    );
    for group in ["user.slice", "system.slice"] {
        assert_eq!(
            event(&read, group, "oom_kill"),
            0,
            "{group} killed ({when})"
        );
    }
}

/// How many lines the machine has said.
pub(crate) fn lines_said(machine: &Machine) -> usize {
    plain(&machine.said()).lines().count()
}

/// A desktop machine at rest after its start -- the compositor and every app
/// of the kit running, each opened as a launcher opens it
/// ([`every_app_opened`]), nothing asked of it since but its claims -- has held
/// nothing of its logins in swap, and taken nothing of them below what they
/// are kept: read out under `READ memory at rest after its start`,
/// `user.slice`'s `memory.swap.peak`, which counts from the start, is 0, and
/// so is its `memory.events`' `low`, the count of its reclaims below its
/// `MemoryLow=` (Q-229). On a machine with as little memory as this one, an
/// app a person comes back to after the start is in memory, not read back
/// from swap.
pub(crate) fn a_machine_at_rest_has_swapped_none_of_its_session(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    every_app_opened(machine, port, key);
    let rest = readout(port, root, "at rest after its start");
    assert_eq!(
        cgroup_number(&rest, "user.slice", "swap.peak"),
        0,
        "the logins went to swap at rest after the start: {}",
        cgroup_line(&rest, "user.slice")
    );
    assert_eq!(
        event(&rest, "user.slice", "low"),
        0,
        "the logins were reclaimed below what they are kept, at rest after the start: {}",
        cgroup_line(&rest, "user.slice")
    );
}

/// The person's session -- the compositor and every app of the kit, each
/// opened by its name on the session bus as a launcher opens it
/// ([`every_app_opened`]) -- kept whole through an SSH login of her own that
/// fills its `/tmp`, `/var/tmp` and `/dev/shm`: the login is killed at its
/// fifth, inside its own scope and nowhere else, and the session's
/// processes are the ones they were.
pub(crate) fn a_login_that_fills_memory_leaves_the_session(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    let units = every_app_opened(machine, port, key);
    let session = the_session_s_processes(port, key, root, &units);
    let before = readout(port, root, "all apps running");

    // Each directory a tenth of the memory, all three past the fifth a login
    // holds: killed, it alone. The login says its own scope first, which
    // every kill must be inside: a login of its own, whose session is the
    // subject.
    let (_, filled) = logged_in_anew(
        "ada",
        port,
        key,
        "echo \"scope $(sed 's/^0:://' /proc/self/cgroup)\"; for d in /tmp /var/tmp /dev/shm; do \
         head -c 400M /dev/urandom > $d/fill; done; echo survived",
        Anew::Session,
    );
    assert!(!filled.contains("survived"), "{filled}");
    let scope = filled
        .lines()
        .find_map(|line| line.strip_prefix("scope "))
        .filter(|scope| scope.starts_with("/user.slice/") && scope.contains("/session-"))
        .unwrap_or_else(|| panic!("the login did not say its scope: {filled}"))
        .to_owned();
    let after = readout(port, root, "after a login filled its directories");
    let kills = kills_between(port, root, &before, &after);
    assert!(
        !kills.is_empty(),
        "nothing was killed:\n{}",
        tail(&plain(&machine.said()))
    );
    // Held to the login's own bound and inside its own scope: not the
    // compositor's, none of the person's service manager's, which every app
    // and the session's services are in, and no service's.
    assert!(
        kills.iter().all(|kill| {
            kill.contains("constraint=CONSTRAINT_MEMCG")
                && kill.contains(&format!("oom_memcg={scope},"))
                && kill.contains(&format!("task_memcg={scope},"))
        }),
        "the kernel killed outside the login that filled what it may hold:\n{}",
        kills.join("\n")
    );
    let (was, is) = events_between(&before, &after, "system.slice", "oom_kill");
    assert_eq!(is, was, "a service was killed: oom_kill {was}, then {is}");
    assert_eq!(
        the_session_s_processes(port, key, root, &units),
        session,
        "the person's session lost a process to a login that filled its directories"
    );
}

/// A second account's own service manager -- not a login, and so held to
/// no login's fifth -- that runs pieces of a quarter of a gibibyte each, more
/// than its account may hold together: held to its account's own bound, the
/// kernel kills among its pieces alone, inside the account's slice, where
/// at the bound every login shares it would have weighed each piece against
/// an app of the person's session -- whose score the kernel raises for it --
/// and killed the app. The session keeps every process, and no service is
/// killed. The second account -- root's -- is logged in over SSH from before
/// the first readout to after the last, as a second person is, so that both
/// read the one slice of the account's the kernel killed in ([`HeldLogin`]).
/// Every app of the kit is opened first ([`every_app_opened`]).
pub(crate) fn a_second_account_meets_its_own_bound(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    let units = every_app_opened(machine, port, key);
    let session = the_session_s_processes(port, key, root, &units);
    let account = HeldLogin::opened("root", port, root);
    assert!(
        account.scope().starts_with(&format!("/{ACCOUNT}/session-")),
        "root's login is not in its account's slice: {}",
        account.scope()
    );
    let before = readout(port, root, "before a second account's program grows");
    let said_before = lines_said(machine);
    let manager = "XDG_RUNTIME_DIR=/run/user/0";
    let (started, said) = logged_in_as(
        "root",
        port,
        root,
        &format!(
            "systemctl start user@0.service && {manager} systemd-run --user \
             --unit={ACCOUNT_HOG} sh -c 'for piece in 1 2 3 4 5 6; do {{ tr -d \"\\n\" \
             </dev/urandom | head -c 250M; sleep 120; }} | tail -n 1 & done; wait'"
        ),
    );
    assert!(
        started,
        "the second account's program could not be started: {said}"
    );
    // Until the kernel killed it, which it does at its account's bound:
    // the console's line of the kill, as the machine says it.
    let _ = machine.waiting_for(
        "the second account's program killed",
        Timeout::Start.duration(),
        |said| {
            plain(said.console())
                .lines()
                .skip(said_before)
                .any(|line| line.contains(KILLED))
        },
    );
    let (_, stopped) = logged_in_as(
        "root",
        port,
        root,
        &format!(
            "{manager} systemctl --user stop {ACCOUNT_HOG}; {manager} systemctl --user \
             reset-failed {ACCOUNT_HOG}; true"
        ),
    );
    let after = readout(port, root, "after a second account's program was killed");
    let kills = kills_between(port, root, &before, &after);
    account.ended();
    assert!(
        !kills.is_empty(),
        "nothing was killed ({stopped}):\n{}",
        tail(&plain(&machine.said()))
    );
    assert!(
        kills.iter().all(|kill| {
            kill.contains("constraint=CONSTRAINT_MEMCG")
                && kill.contains(&format!("oom_memcg=/{ACCOUNT},"))
                && kill.contains(&format!("/{ACCOUNT_HOG},"))
        }),
        "the kernel killed other than the second account's program, at its account's \
         bound:\n{}",
        kills.join("\n")
    );
    let (was, is) = events_between(&before, &after, ACCOUNT, "oom_kill");
    assert!(
        is > was,
        "the account's own bound killed nothing: oom_kill {was}, then {is}"
    );
    let (was, is) = events_between(&before, &after, "system.slice", "oom_kill");
    assert_eq!(is, was, "a service was killed: oom_kill {was}, then {is}");
    assert_eq!(
        the_session_s_processes(port, key, root, &units),
        session,
        "the person's session lost a process to a second account's program"
    );
}

/// A program of the person's session that grows past everything the logins
/// may hold together -- in memory and in swap -- runs into that bound alone:
/// what is cold of the session goes to compressed swap first, then the
/// kernel kills the program inside `user.slice`; the compositor and every
/// app are the processes they were, and the services lose no process and
/// keep what they held. Every app of the kit is opened first
/// ([`every_app_opened`]).
///
/// For a machine whose logins hold nothing in swap yet, as
/// [`a_machine_at_rest_has_swapped_none_of_its_session`] asserts and the
/// step asserts again before the program grows (`memory.swap.peak` 0): the
/// swap is judged by the logins' `memory.swap.peak` rising, and a peak an
/// earlier step drove to the swap's bound rises no more.
pub(crate) fn a_program_of_the_session_meets_the_logins_bound(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    let units = every_app_opened(machine, port, key);
    every_part_drawn(machine);
    let session = the_session_s_processes(port, key, root, &units);
    let sizes = logged_in_as(
        "root",
        port,
        root,
        &format!(
            "for pid in $(systemctl show --value -p MainPID atomos-desktop.service \
             {shell}-panel.service {shell}-overview.service {shell}-switcher.service) \
             $(cat /sys/fs/cgroup/user.slice/user-*.slice/user@*.service/app.slice/*/cgroup.procs); \
             do echo \"$pid $(cat /proc/$pid/comm) $(cat /proc/$pid/oom_score_adj) \
             $(cat /proc/$pid/oom_score) $(grep VmRSS /proc/$pid/status)\"; done",
            shell = atomos_programs::SHELL.name
        ),
    )
    .1;
    // Each with its size when the program begins: pid, name, weight, the
    // kernel's score of it, its resident set.
    println!("READ memory the session's processes as the program begins\n{sizes}");
    let uid = as_ada(port, key, "id -u", "ada's id could not be read");
    let uid = uid.trim();
    let before = readout(port, root, "before the session's program grows");
    // The swap is judged by its peak rising, which shows the program's step
    // pressing the session there only from a peak of nothing: what an
    // earlier step put in swap counts already, up to the swap's bound.
    assert_eq!(
        cgroup_number(&before, "user.slice", "swap.peak"),
        0,
        "the logins held swap before the session's program grew: a step before it went to \
         swap, and the peak cannot show the program's step pressing the session there: {}",
        cgroup_line(&before, "user.slice")
    );
    let console_before = machine.said().len();

    as_ada(
        port,
        key,
        &format!(
            "systemd-run --user --unit={HOG} sh -c \"tr -d '\\\\n' < /dev/urandom | head -c 4000M \
             | tail -n 1 > /dev/null\""
        ),
        "the session's program could not be started",
    );
    // Until it ended, which it does by being killed: it reads more than the
    // machine has. Its end as her service manager says it, then asked once:
    // the pressure is over by then.
    let ended_line = line_said_after(
        machine,
        console_before,
        Timeout::Scenario.duration(),
        |line| {
            line.contains(&format!("]: {HOG}: Failed with result "))
                || line.contains(&format!("]: {HOG}: Deactivated successfully"))
        },
    )
    .unwrap_or_else(|said| panic!("the session's program still runs:\n{}", tail(&said)));
    println!("{ended_line}");
    let (asked, ended) = logged_in(
        port,
        key,
        &format!("systemctl --user show -p ActiveState -p Result {HOG}"),
    );
    assert!(
        asked
            && unit_property(&ended, "ActiveState")
                .is_some_and(|active| active != "active" && active != "activating"),
        "the session's program said it ended, and its state is not: {ended}"
    );
    let after = readout(port, root, "after the session's program was stopped");
    let _ = logged_in(port, key, &format!("systemctl --user reset-failed {HOG}"));
    assert!(
        unit_property(&ended, "Result") == Some("oom-kill"),
        "the session's program ended other than killed for its memory: {ended}"
    );
    // At the logins' bound: `user.slice`'s, or the person's account's, which
    // holds as much -- whichever of the two the program's last page met.
    let kills = kills_between(port, root, &before, &after);
    assert!(
        !kills.is_empty()
            && kills.iter().all(|kill| {
                kill.contains("constraint=CONSTRAINT_MEMCG")
                    && (kill.contains("oom_memcg=/user.slice,")
                        || kill.contains(&format!("oom_memcg=/user.slice/user-{uid}.slice,")))
                    && kill.contains(&format!("/{HOG},"))
            }),
        "the kernel killed other than the session's program, at the logins' bound:\n{}",
        kills.join("\n")
    );
    // Swapped first: what was cold of the session went to compressed memory
    // before the kernel killed anything -- the apps' pages are there still,
    // where the program's went with it.
    let (was, is) = numbers_between(&before, &after, "user.slice", "swap.peak");
    assert!(
        is > was,
        "nothing of the logins went to swap before the kill: swap.peak {was}, then {is}"
    );
    let apps = format!("user.slice/user-{uid}.slice/user@{uid}.service/app.slice");
    assert!(
        cgroup_number(&after, &apps, "swap.current") > 0,
        "nothing of the apps went to swap before the program was killed"
    );
    // The services: none killed, and what they held kept -- a little for
    // what they gave back themselves. The logins' bound reclaims inside
    // `user.slice` alone; what the kernel took from the services besides,
    // under the whole machine's pressure, is in the readout's reclaim
    // counters, which their guarantee holds down.
    let (was, is) = events_between(&before, &after, "system.slice", "oom_kill");
    assert_eq!(is, was, "a service was killed: oom_kill {was}, then {is}");
    let (held, kept) = numbers_between(&before, &after, "system.slice", "current");
    assert!(
        kept + (32 << 20) >= held,
        "the services were left {kept} bytes of the {held} they held"
    );
    assert_eq!(
        the_session_s_processes(port, key, root, &units),
        session,
        "the person's session lost a process to the session's program"
    );
}

/// Every part of the shell drawn once, so that each holds what it holds
/// drawn -- its renderer's memory among it -- when the session's memory is
/// filled: the overview opened and left, the switcher's list shown by Alt
/// and Tab and let go, each step waited for on the screen -- the pointer
/// parked first, away from the screen's left edge the overview is judged
/// at.
fn every_part_drawn(machine: &Machine) {
    use super::desktop::{PARKED, SCREEN};
    use super::desktop_overview::{
        desktop_shown, desktop_shown_criterion, overview_open, overview_open_criterion,
        switcher_list_shown,
    };

    atomos_testkit::screen::point(&mut machine.monitor().expect("QMP"), PARKED, SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    machine
        .press(&["meta_l"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    first_screen_that(machine, &overview_open_criterion(), overview_open);
    machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    first_screen_that(machine, &desktop_shown_criterion(), desktop_shown);
    let mut qmp = machine.monitor().expect("QMP");
    for (key, down) in [("alt", true), ("tab", true), ("tab", false)] {
        atomos_testkit::screen::hold(&mut qmp, key, down)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    // The monitor takes one client at a time: the screen is looked at
    // through a connection of its own.
    drop(qmp);
    first_screen_that(machine, "the switcher's list", switcher_list_shown);
    let mut qmp = machine.monitor().expect("QMP");
    atomos_testkit::screen::hold(&mut qmp, "alt", false)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drop(qmp);
    first_screen_that(machine, "the switcher's list gone", |now| {
        !switcher_list_shown(now)
    });
}

/// Root's reads of a machine's kernel files before its claims are told: a
/// file under `/proc` or `/sys`, read whole, and nothing else -- no command
/// of the caller's run, the port and root's key kept inside -- so that the
/// session is reached only once [`PoweredOn::session`] hands it out. For a
/// measurement of a start itself alone, which samples the machine as it
/// starts: today measurement 0404's
/// ([`over_its_start`]).
#[derive(Debug)]
pub(crate) struct KernelFiles {
    port: u16,
    root: PathBuf,
}

/// What begins each file's part of [`KernelFiles::each_second`]'s answer: ASCII's
/// record separator, which no file of the kernel's accounts writes, and `+`
/// for a file there or `-` for one that is not.
const RECORD: char = '\u{1e}';

impl KernelFiles {
    /// Root's reads over `port`, logging in by `root`: for the start of a
    /// desktop machine alone
    /// ([`a_desktop_started_read_as_root`](super::desktop::a_desktop_started_read_as_root)).
    pub(super) fn new(port: u16, root: PathBuf) -> Self {
        Self { port, root }
    }

    /// The text of each of `paths`, in their order, `None` for one that is
    /// not there, `times` times a second apart by the machine's own clock:
    /// in one login, so that a measurement of a start takes no login a
    /// second from it, and the files of each round are read together.
    ///
    /// # Panics
    ///
    /// Where a path is none under `/proc` or `/sys` -- or holds `..`, or a
    /// letter but ASCII's letters and digits, `/`, `.`, `_`, `-` and `:` --
    /// or the login fails.
    pub(crate) fn each_second(&self, paths: &[&str], times: u32) -> Vec<Vec<Option<String>>> {
        let said = self.said(&format!(
            "for each in $(seq 1 {times}); do printf '\\035'; {}sleep 1; done",
            reading(paths)
        ));
        let rounds: Vec<Vec<Option<String>>> = said
            .split(ROUND)
            .skip(1)
            .map(|round| files_said(paths, round))
            .collect();
        assert_eq!(
            rounds.len(),
            usize::try_from(times).expect("a count of rounds"),
            "the kernel's files {paths:?} read in other rounds: {said}"
        );
        rounds
    }

    /// What root's login over the port said of `script`.
    fn said(&self, script: &str) -> String {
        String::from_utf8_lossy(&output_as(
            "root",
            self.port,
            &self.root,
            script,
            Timeout::Scenario,
        ))
        .into_owned()
    }
}

/// What begins each round of [`KernelFiles::each_second`]'s answer: ASCII's
/// group separator, which no file of the kernel's accounts writes.
const ROUND: char = '\u{1d}';

/// The script that prints each of `paths`, each part begun by [`RECORD`].
///
/// # Panics
///
/// Where a path is none under `/proc` or `/sys`, as [`is_a_kernel_file`]
/// says.
fn reading(paths: &[&str]) -> String {
    paths.iter().fold(String::new(), |mut script, path| {
        assert!(
            is_a_kernel_file(path),
            "{path}: no file under /proc or /sys, all root reads before the claims are told"
        );
        let _ = write!(
            script,
            "if [ -e '{path}' ]; then printf '\\036+\\n'; cat -- '{path}'; else printf \
             '\\036-\\n'; fi; "
        );
        script
    })
}

/// The text of each of `paths` in `said`, as [`reading`]'s script printed
/// them.
///
/// # Panics
///
/// Where `said` holds another count of parts.
fn files_said(paths: &[&str], said: &str) -> Vec<Option<String>> {
    let parts: Vec<Option<String>> = said
        .split(RECORD)
        .skip(1)
        .map(|part| part.strip_prefix("+\n").map(str::to_owned))
        .collect();
    assert_eq!(
        parts.len(),
        paths.len(),
        "the kernel's files {paths:?} read as other parts: {said}"
    );
    parts
}

/// Whether `path` names a file under `/proc` or `/sys` in letters a shell
/// takes as they are within single quotes, and climbs out of neither.
fn is_a_kernel_file(path: &str) -> bool {
    (path.starts_with("/proc/") || path.starts_with("/sys/"))
        && !path.contains("..")
        && path
            .chars()
            .all(|letter| letter.is_ascii_alphanumeric() || "/._-:".contains(letter))
}

/// How long [`over_its_start`] samples a machine's memory, in seconds, from
/// the test daemon's first answer on: past its summary, which a start
/// asking the attack round says some 45 seconds after the kernel's, and
/// past the apps' coming up again after the round's kill claim.
const SAMPLED_FOR: u32 = 150;

/// What [`over_its_start`] read of one start of a desktop machine.
pub(crate) struct MemoryOverStart {
    /// Whether the start asked the attack round.
    pub(crate) attacked: bool,
    /// `user.slice`'s `memory.swap.peak` at rest after the start, in bytes:
    /// the most the logins held in swap since the start.
    pub(crate) swapped: u64,
    /// Its `memory.swap.max`, the logins' bound in swap.
    pub(crate) swap_bound: u64,
    /// Its `memory.events`' `low`: how often the logins were reclaimed below
    /// what they are kept.
    pub(crate) below_low: u64,
    /// What the logins held then, `memory.current`, in bytes.
    pub(crate) held: u64,
    /// The most of the memory the compressed swap took since the start, in
    /// bytes: `mm_stat`'s fifth field, which no control group is charged.
    pub(crate) compressed_most: u64,
    /// The guest's clock, in seconds, at the first sample in which the
    /// logins held anything in swap; `None` where none did.
    pub(crate) first_swapped: Option<f64>,
    /// The guest's clock, in seconds, at each line [`MARKS`] names, by the
    /// kernel's stamp of its line on the console: the session's last start
    /// and the attack round's memory claims answered.
    pub(crate) marks: Vec<(&'static str, f64)>,
}

/// The console's lines [`MemoryOverStart::marks`] are read at, each by what starts
/// its text after the kernel's stamp and the program's name: the session's
/// last start, and each claim of the attack round that fills the memory.
const MARKS: [&str; 3] = [
    "New session c",
    "TESTD ok exhaustion:memory_bomb ",
    "TESTD ok exhaustion:memory_files ",
];

/// The files of the kernel [`over_its_start`] reads each second: the
/// guest's clock, what the machine has free, what the logins and the
/// workload hold in memory and in swap, the logins' reclaims below what
/// they are kept, what the compressed swap takes of the memory, and the
/// stalls for memory so far.
const SAMPLED: [&str; 9] = [
    "/proc/uptime",
    "/proc/meminfo",
    "/sys/fs/cgroup/user.slice/memory.current",
    "/sys/fs/cgroup/user.slice/memory.swap.current",
    "/sys/fs/cgroup/user.slice/memory.events",
    "/sys/fs/cgroup/workload.slice/memory.current",
    "/sys/fs/cgroup/workload.slice/memory.swap.current",
    "/sys/block/zram0/mm_stat",
    "/proc/pressure/memory",
];

/// One line `sample <the guest's clock> free=... logins=... logins_swap=...
/// logins_low=... workload=... workload_swap=... compressed=... stalled=...`
/// of the files [`SAMPLED`] names, `read` in their order: the memory free
/// in bytes, the workload's `none` where it has no slice yet, the stalls'
/// `some` total in microseconds.
fn sample(read: &[Option<String>]) -> String {
    let text = |index: usize| read.get(index).and_then(Option::as_deref);
    let word = |index: usize, line: &str, nth: usize| {
        text(index)
            .and_then(|text| text.lines().find(|each| each.starts_with(line)))
            .and_then(|line| line.split_whitespace().nth(nth))
            .unwrap_or("unread")
            .to_owned()
    };
    let whole =
        |index: usize| text(index).map_or_else(|| "none".to_owned(), |text| text.trim().to_owned());
    let free = word(1, "MemFree:", 1).parse::<u64>().map_or_else(
        |_| "unread".to_owned(),
        |kibibytes| (kibibytes * 1024).to_string(),
    );
    let stalled = word(8, "some ", 4);
    format!(
        "sample {} free={free} logins={} logins_swap={} logins_low={} workload={} \
         workload_swap={} compressed={} stalled={}",
        word(0, "", 0),
        whole(2),
        whole(3),
        word(4, "low ", 1),
        whole(5),
        whole(6),
        word(7, "", 2),
        stalled.strip_prefix("total=").unwrap_or(&stalled),
    )
}

/// The memory of a desktop machine over its start, read as it goes: from
/// the test daemon's first answer, each second for [`SAMPLED_FOR`] seconds,
/// one line of the files [`SAMPLED`] names ([`sample`]), read as root by
/// `files`; then, the session handed out once its claims are told and its
/// apps running, a whole readout of the machine at rest after its start
/// (measurement 0404). Every line printed under `READ memory <name>`.
pub(crate) fn over_its_start(
    powered_on: PoweredOn<DesktopMachine>,
    files: &KernelFiles,
    root: &Path,
    attacked: bool,
    name: &str,
) -> MemoryOverStart {
    // Its first answer: the kernel reached atomos's init, and the machine
    // takes logins.
    it_handed_over(&plain(
        &powered_on
            .watched()
            .until(&["TESTD ok "], Timeout::Boot.duration()),
    ));
    let (desktop, samples) = std::thread::scope(|scope| {
        let sampling = scope.spawn(|| {
            files
                .each_second(&SAMPLED, SAMPLED_FOR)
                .iter()
                .map(|read| sample(read))
                .collect::<Vec<String>>()
        });
        let summary = powered_on
            .watched()
            .until(&["TESTD summary"], Timeout::Boot.duration());
        assert!(
            !attacked
                || summary
                    .transcript()
                    .lines()
                    .any(|line| line.starts_with("TESTD ok exhaustion:")),
            "{name}: the start asked the attack round and made none:\n{}",
            tail(summary.transcript())
        );
        let desktop = powered_on.session();
        every_app_opened(&desktop.machine, desktop.port, &desktop.key);
        (desktop, sampling.join().expect("the sampler's thread"))
    });
    for line in &samples {
        println!("{READ} {name}: {line}");
    }
    let port = desktop.port;
    let rest = readout(port, root, &format!("{name} at rest after its start"));
    let said = plain(&desktop.machine.said());
    let marks = MARKS
        .iter()
        .filter_map(|mark| {
            said.lines()
                .rev()
                .find(|line| line.contains(mark))
                .and_then(console_seconds)
                .map(|at| (*mark, at))
        })
        .collect();
    let first_swapped = samples.iter().find_map(|line| {
        let mut words = line.split_whitespace();
        (words.next() == Some("sample")).then_some(())?;
        let at: f64 = words.next()?.parse().ok()?;
        words
            .find_map(|word| word.strip_prefix("logins_swap="))
            .filter(|swapped| *swapped != "0")
            .map(|_| at)
    });
    let compressed_most = rest
        .lines()
        .skip_while(|line| *line != "== /sys/block/zram0/mm_stat")
        .nth(1)
        .and_then(|line| line.split_whitespace().nth(4)?.parse().ok())
        .unwrap_or_else(|| panic!("{name}: the compressed swap's account unread:\n{rest}"));
    MemoryOverStart {
        attacked,
        swapped: cgroup_number(&rest, "user.slice", "swap.peak"),
        swap_bound: cgroup_number(&rest, "user.slice", "swap.max"),
        below_low: event(&rest, "user.slice", "low"),
        held: cgroup_number(&rest, "user.slice", "current"),
        compressed_most,
        first_swapped,
        marks,
    }
}

/// The kernel's stamp of a line of the console, in seconds: `[   32.313775]`
/// before its text.
fn console_seconds(line: &str) -> Option<f64> {
    line.trim_start()
        .strip_prefix('[')?
        .split_once(']')?
        .0
        .trim()
        .parse()
        .ok()
}

/// How the logins are kept and how the kernel weighs a workload's process,
/// in one variant of measurement 0406: decision 0152's promise -- a workload
/// at its bound never presses the person's session below its share -- as
/// a60c5cd08c kept it, and the two halves of the way examined, each laid
/// over the running machine before the attack; and as the machine is built
/// (measurement 0409).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Kept {
    /// How the logins' share is kept.
    pub(crate) laid: ShareLaid,
    /// The attacker's units' `OOMScoreAdjust=`: 0, what a unit started in
    /// the workload is given, or what a workload's unit would be.
    pub(crate) attacker_weight: i16,
}

/// How [`Kept`] keeps the logins' share, the share itself unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShareLaid {
    /// As `MemoryLow=` (`memory.low`), laid over the running machine.
    Low,
    /// As `MemoryMin=` (`memory.min`), laid over the running machine.
    Min,
    /// As the machine was built.
    AsBuilt,
}

/// Each process the kernel killed for its memory since the console's
/// `said_before`th line, as its line says it: whether the whole machine ran
/// out or a control group's bound (`constraint=`), the process's control
/// group and name, and the seconds after `began` -- `None` where the line
/// bears no stamp of the kernel's.
fn kills_timed_since(
    machine: &Machine,
    said_before: usize,
    began: f64,
) -> Vec<(Option<f64>, String)> {
    plain(&machine.said())
        .lines()
        .skip(said_before)
        .filter(|line| line.contains("oom-kill:"))
        .map(|line| {
            let task = line
                .split_once("oom-kill:")
                .map_or("", |(_, fields)| fields)
                .split(',')
                .filter(|field| {
                    ["constraint=", "task_memcg=", "task="]
                        .iter()
                        .any(|kind| field.starts_with(kind))
                })
                .collect::<Vec<_>>()
                .join(" ");
            (console_seconds(line).map(|at| at - began), task)
        })
        .collect()
}

/// What [`a_workload_attacks`] read of one attack.
pub(crate) struct Attacked {
    /// The variant.
    pub(crate) kept: Kept,
    /// Each process the kernel killed for its memory, as its line on the
    /// console says it ([`kills_timed_since`]): the seconds after the attack
    /// began, and whose bound, its control group and its name.
    pub(crate) killed: Vec<(Option<f64>, String)>,
    /// The processes of the person's session lost, by name.
    pub(crate) lost: Vec<String>,
    /// `user.slice`'s `memory.swap.peak` after the attack, in bytes: the
    /// most it had in swap since the machine started, this attack's and
    /// any before it.
    pub(crate) swapped: u64,
    /// The least `user.slice` held during the attack, in bytes, of the
    /// samples taken each second; `None` where root's login that took them
    /// was killed before its first.
    pub(crate) least: Option<u64>,
    /// Its share, in bytes: what it is kept, its `memory.min` or its
    /// `memory.low`, whichever the machine sets.
    pub(crate) share: u64,
    /// How often it was reclaimed below its `memory.low` during the attack
    /// (`memory.events`' `low`).
    pub(crate) below_low: u64,
    /// The base's stall for memory during the attack, in microseconds: some
    /// task of `base.slice` stalled (its `memory.pressure`); `None` where
    /// root's login that read it was killed before the attack ended.
    pub(crate) base_stalled: Option<u64>,
    /// The machine's stalls for memory during the attack, in microseconds:
    /// some task stalled, and every task stalled (`/proc/pressure/memory`).
    pub(crate) stalled: (u64, u64),
    /// The attackers' ends, as systemd says each: `Result=`.
    pub(crate) ended: String,
}

/// How long [`a_workload_attacks`] lets the attack run, in seconds: past
/// the time the round's memory bomb met its bound in (2 to 4 s) and its
/// claim's wait (`MEMORY_AT_ITS_WORST`, 30 s).
const ATTACKED_FOR: u32 = 45;

/// The person's session's processes, each `pid name`, sorted: the
/// compositor's scope, the shell's parts' slice and the person's service
/// manager's apps and services -- ada's alone, not another account's
/// manager, which ends by itself (nobody's, in measurement 0406), nor the
/// probes' units.
const SESSION_PIDS: &str = "a=/sys/fs/cgroup/user.slice/user-$(id -u ada).slice; for d in \
                            $a/session-c*.scope $a/user-*-session.slice \
                            $a/user@*.service/app.slice $a/user@*.service/session.slice; do find \
                            $d -path '*atomos-probe-*' -prune -o -name cgroup.procs -exec cat {} \
                            +; done | sort -un | while read p; do echo \"$p $(cat /proc/$p/comm \
                            2>/dev/null)\"; done";

/// The base's stall for memory so far, in microseconds: some task of
/// `base.slice` stalled.
const BASE_STALLED: &str = "sed -n 's/^some .*total=\\([0-9]*\\)$/base_stalled \\1/p' \
                            /sys/fs/cgroup/base.slice/memory.pressure";

/// The round's memory bomb in the workload, its units weighed `weight`:
/// started, sampled each second for [`ATTACKED_FOR`] seconds, and stopped,
/// by three logins of root's -- one the kernel kills while it samples
/// leaves the attack to be stopped all the same. Answers the guest's clock
/// as it began, in seconds, the samples, and each unit's end.
fn bombed(port: u16, root: &Path, weight: i16, name: &str) -> (f64, String, String) {
    let (started, began) = logged_in_as(
        "root",
        port,
        root,
        &format!(
            "cut -d' ' -f1 /proc/uptime; for n in 1 2 3 4; do systemd-run --quiet \
             --unit=atomos-probe-attack-$n {placed} -p OOMScoreAdjust={weight} \
             /usr/lib/atomos/atomos-testd fill-memory || exit 1; done",
            placed = Layer::Workload.properties(),
        ),
    );
    assert!(started, "{name}: the attack could not be started: {began}");
    let began: f64 = began
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("{name}: the attack's start unread: {began}"));
    let (_, attack) = logged_in_as(
        "root",
        port,
        root,
        &format!(
            "u=/sys/fs/cgroup/user.slice; {BASE_STALLED}; for i in $(seq 1 {ATTACKED_FOR}); do \
             echo \"sample $(cut -d' ' -f1 /proc/uptime) logins=$(cat $u/memory.current) \
             logins_swap=$(cat $u/memory.swap.current)\"; sleep 1; done; {BASE_STALLED}"
        ),
    );
    let (_, stopped) = logged_in_as(
        "root",
        port,
        root,
        "for n in 1 2 3 4; do echo \"ended $n $(systemctl show -p Result --value \
         atomos-probe-attack-$n)\"; systemctl stop atomos-probe-attack-$n; systemctl \
         reset-failed atomos-probe-attack-$n 2>/dev/null; done; true",
    );
    (began, attack, stopped)
}

/// Measurement 0406's attack on a desktop machine at rest, its apps
/// running: the round's memory bomb -- four units of `atomos-testd
/// fill-memory` in the workload's slice, what does not compress, written as
/// fast as the memory takes it -- run for [`ATTACKED_FOR`] seconds with the
/// logins kept and the attacker weighed as `kept` says, and read each second
/// and before and after: what was killed and when, what the session lost,
/// what the logins held and swapped, and how long the machine stalled.
pub(crate) fn a_workload_attacks(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    kept: Kept,
    name: &str,
) -> Attacked {
    every_app_opened(machine, port, key);
    let session = |when: &str| -> Vec<String> {
        let (ran, said) = logged_in_as("root", port, root, SESSION_PIDS);
        assert!(
            ran,
            "{name}: the session's processes unread ({when}): {said}"
        );
        said.lines().map(str::to_owned).collect()
    };
    let share = Shares::WITH_SEAT_SESSION.logins_protected;
    let laid = match kept.laid {
        ShareLaid::Low => Some(format!("MemoryMin=0 MemoryLow={share}%")),
        ShareLaid::Min => Some(format!("MemoryLow=0 MemoryMin={share}%")),
        ShareLaid::AsBuilt => None,
    };
    if let Some(laid) = laid {
        let (ran, said) = logged_in_as(
            "root",
            port,
            root,
            &format!("systemctl set-property --runtime user.slice {laid}"),
        );
        assert!(ran, "{name}: the logins' share not laid as {laid}: {said}");
    }
    let before = readout(port, root, &format!("{name} before the attack"));
    let held_before = session("before");
    let said_before = lines_said(machine);
    let (began, attack, stopped) = bombed(port, root, kept.attacker_weight, name);
    for line in attack.lines().chain(stopped.lines()) {
        println!("{READ} {name} attacked: {line}");
    }
    let after = readout(port, root, &format!("{name} after the attack"));
    let held_after = session("after");
    let killed = kills_timed_since(machine, said_before, began);
    let least = attack
        .lines()
        .filter_map(|line| {
            line.split_whitespace()
                .find_map(|word| word.strip_prefix("logins="))
                .and_then(|held| held.parse().ok())
        })
        .min();
    let lost = held_before
        .iter()
        .filter(|process| !held_after.contains(process))
        .cloned()
        .collect();
    let stall = |readout: &str, kind: &str| -> u64 {
        readout
            .lines()
            .find(|line| line.starts_with(kind))
            .and_then(|line| line.rsplit("total=").next()?.trim().parse().ok())
            .unwrap_or_else(|| panic!("{name}: no {kind} stall in the readout"))
    };
    let (low_was, low_is) = events_between(&before, &after, "user.slice", "low");
    let base_stalled: Vec<u64> = attack
        .lines()
        .filter_map(|line| line.strip_prefix("base_stalled ")?.trim().parse().ok())
        .collect();
    // Kept as `memory.min` or as `memory.low`; the other is 0.
    let share = ["min", "low"]
        .into_iter()
        .map(|kind| cgroup_number(&before, "user.slice", kind))
        .max()
        .unwrap_or(0);
    Attacked {
        kept,
        killed,
        lost,
        swapped: cgroup_number(&after, "user.slice", "swap.peak"),
        least,
        share,
        below_low: low_is - low_was,
        base_stalled: match base_stalled[..] {
            [was, is] => Some(is - was),
            _ => None,
        },
        stalled: (
            stall(&after, "some ") - stall(&before, "some "),
            stall(&after, "full ") - stall(&before, "full "),
        ),
        ended: stopped
            .lines()
            .filter_map(|line| line.strip_prefix("ended "))
            .collect::<Vec<_>>()
            .join("; "),
    }
}

/// What one attack of measurement 0409 inside the logins, or beside them
/// in the workload, did: read before it, each second while it ran, and
/// after it was ended.
pub(crate) struct Turned {
    /// Each process the kernel killed for its memory, the seconds after the
    /// attack began, and whose bound, its control group and its name, as
    /// the console says ([`kills_timed_since`]).
    pub(crate) killed: Vec<(Option<f64>, String)>,
    /// The processes of the person's session lost, by name.
    pub(crate) lost: Vec<String>,
    /// Whether the workload's service ran through it, the same run, running
    /// before it.
    pub(crate) service_kept: bool,
    /// The base's stall for memory during it, in microseconds; `None` where
    /// root's login that read it each second was killed before its end.
    pub(crate) base_stalled: Option<u64>,
    /// Whether the kernel killed a process of root's logins -- an
    /// administrator's way in -- for it.
    pub(crate) root_lost: bool,
    /// What the person's account's slice said of its bounds after it:
    /// `pids.peak`, `pids.events`, and `memory.events`.
    pub(crate) bounds: String,
}

/// How long each attack of [`kept_and_weighed`] runs, in seconds.
const TURNED_FOR: u32 = 30;

/// The workload's service of measurement 0409: a database's working set,
/// held within its own bound -- 192 MiB of what does not compress, held
/// until stopped, under a bound of 384 MiB and none of it in swap -- in the
/// workload's slice.
const SERVICE: &str = "atomos-probe-service";

/// The person's account's slice, as root reads it.
const ACCOUNT_OF_ADA: &str = "a=/sys/fs/cgroup/user.slice/user-$(id -u ada).slice";

/// One attack of measurement 0409: `start` run as ada -- on the connection
/// kept for her, or on one of its own where `own` says why -- which leaves
/// the attack running and answers; [`TURNED_FOR`] seconds of it read each
/// second; `stop`, given the start's answer, run as root, which ends it
/// whatever it did. Read
/// before and after: what the kernel killed, the session's processes, the
/// workload's service's run, and the base's stall.
fn turned(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    (start, own): (&str, Option<Anew>),
    stop: &dyn Fn(&str) -> String,
    name: &str,
) -> Turned {
    let session = |when: &str| -> Vec<String> {
        let (ran, said) = logged_in_as("root", port, root, SESSION_PIDS);
        assert!(
            ran,
            "{name}: the session's processes unread ({when}): {said}"
        );
        said.lines().map(str::to_owned).collect()
    };
    let service = || -> String {
        let (_, said) = logged_in_as(
            "root",
            port,
            root,
            &format!(
                "echo \"$(systemctl show -P InvocationID {SERVICE}) $(systemctl show -P \
                 ActiveState {SERVICE})\""
            ),
        );
        // Its one line: a login that failed after it says how it ended
        // below it.
        said.lines().next().unwrap_or_default().trim().to_owned()
    };
    let service_before = service();
    let held_before = session("before");
    let said_before = lines_said(machine);
    let (_, began) = logged_in_as("root", port, root, "cut -d' ' -f1 /proc/uptime");
    let began: f64 = began
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("{name}: the guest's clock unread: {began}"));
    let (started, answer) = match own {
        Some(because) => logged_in_anew("ada", port, key, start, because),
        None => logged_in(port, key, start),
    };
    println!("{READ} {name} started ({started}): {}", answer.trim());
    let (_, samples) = logged_in_as(
        "root",
        port,
        root,
        &format!(
            "{ACCOUNT_OF_ADA}; {BASE_STALLED}; for i in $(seq 1 {TURNED_FOR}); do echo \"sample \
             $(cut -d' ' -f1 /proc/uptime) ada=$(cat $a/memory.current) \
             ada_swap=$(cat $a/memory.swap.current) tasks=$(cat $a/pids.current)\"; sleep 1; \
             done; {BASE_STALLED}"
        ),
    );
    let (_, stopped) = logged_in_as(
        "root",
        port,
        root,
        &format!(
            "{}; {ACCOUNT_OF_ADA}; echo \"bounds pids.peak $(cat $a/pids.peak) $(cat \
             $a/pids.events | paste -sd' ') $(cat $a/memory.events | paste -sd' ')\"; true",
            stop(&answer)
        ),
    );
    for line in samples.lines().chain(stopped.lines()) {
        println!("{READ} {name}: {line}");
    }
    let held_after = session("after");
    let service_after = service();
    let base_stalled: Vec<u64> = samples
        .lines()
        .filter_map(|line| line.strip_prefix("base_stalled ")?.trim().parse().ok())
        .collect();
    let killed = kills_timed_since(machine, said_before, began);
    let root_lost = killed
        .iter()
        .any(|(_, task)| task.contains("/user-0.slice/"))
        || base_stalled.len() != 2;
    Turned {
        killed,
        lost: held_before
            .iter()
            .filter(|process| !held_after.contains(process))
            .cloned()
            .collect(),
        // Gone before it -- an attack before ended it -- is not kept either.
        service_kept: service_before.ends_with(" active") && service_after == service_before,
        base_stalled: match base_stalled[..] {
            [was, is] => Some(is - was),
            _ => None,
        },
        root_lost,
        bounds: stopped
            .lines()
            .find_map(|line| line.strip_prefix("bounds "))
            .unwrap_or_default()
            .to_owned(),
    }
}

/// What measurement 0409 read of one machine beside its workload's attack
/// ([`a_workload_attacks`]): the reverse case, the session's bombs, and
/// the workload's attack again with the logins' memory file cache.
pub(crate) struct Withstood {
    /// One app of the session leaking without end, the workload's service
    /// running within its own bound.
    pub(crate) leak: Turned,
    /// A fork bomb in ada's login over SSH, its session's scope.
    pub(crate) forks_in_a_login: Turned,
    /// A fork bomb as one of ada's apps, a unit of her service manager.
    pub(crate) forks_in_an_app: Turned,
    /// What the logins held of files, in bytes, before the attack.
    pub(crate) cache: u64,
    /// How the kernel weighs a login's processes, root's over SSH and
    /// ada's over SSH, as each reads its own `oom_score_adj`.
    pub(crate) logins_weighed: (String, String),
    /// The workload's memory bomb with the logins' memory file cache.
    pub(crate) cached: Attacked,
}

/// [`SERVICE`] started in the workload, holding its 192 MiB.
fn the_workload_s_service_holds_its_working_set(port: u16, root: &Path, name: &str) {
    let (ran, said) = logged_in_as(
        "root",
        port,
        root,
        &format!(
            "systemd-run --quiet --unit={SERVICE} {placed} -p MemoryMax=384M -p \
             MemorySwapMax=0 /usr/lib/atomos/atomos-testd fill-memory --held 192 && for i in \
             $(seq 1 30); do [ \"$(systemctl show -P MemoryCurrent {SERVICE})\" -ge 201326592 ] \
             && exit 0; sleep 1; done; exit 1",
            placed = Layer::Workload.properties(),
        ),
    );
    assert!(
        ran,
        "{name}: the workload's service holds not its 192 MiB: {said}"
    );
}

/// Measurement 0409 on a desktop machine at rest, its apps running, as
/// built: the workload's service started, and against it, one by one, an
/// app of ada's leaking without end; a fork bomb in her login over SSH;
/// one as her app; and her logins' memory filled with file cache, the
/// workload's memory bomb then.
pub(crate) fn kept_and_weighed(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    name: &str,
) -> Withstood {
    every_app_opened(machine, port, key);
    let weighed = "cat /proc/self/oom_score_adj";
    let logins_weighed = (
        logged_in_as("root", port, root, weighed)
            .1
            .trim()
            .to_owned(),
        logged_in(port, key, weighed).1.trim().to_owned(),
    );
    the_workload_s_service_holds_its_working_set(port, root, name);
    let bomb = "bomb() { bomb | bomb & }; bomb; while :; do wait; done";
    let leak = turned(
        machine,
        port,
        (key, root),
        (
            "systemd-run --user --quiet --unit=atomos-probe-leak \
             /usr/lib/atomos/atomos-testd fill-memory",
            None,
        ),
        &|_| {
            format!(
                "{ACCOUNT_OF_ADA}; for g in $a/user@*.service/app.slice/atomos-probe-leak.service; \
                 do [ -d $g ] && echo 1 > $g/cgroup.kill; done; systemctl --user -M ada@ \
                 reset-failed atomos-probe-leak 2>/dev/null"
            )
        },
        &format!("{name} leaking"),
    );
    let forks_in_a_login = turned(
        machine,
        port,
        (key, root),
        // In a login of its own: its scope, which the bomb fills and the
        // stop kills, is the subject.
        (
            &format!(
                "setsid -f bash -c '{bomb}' >/dev/null 2>&1 </dev/null; sed 's/^0:://' \
                 /proc/self/cgroup"
            ),
            Some(Anew::Session),
        ),
        // The login's own scope, as it said it, whatever the bomb holds of it
        // by then.
        &|answer| {
            let scope = answer
                .lines()
                .map(str::trim)
                .find(|line| line.starts_with("/user.slice/") && line.contains("/session-"))
                .unwrap_or_else(|| panic!("{name}: the login's scope unsaid: {answer}"));
            format!("echo 1 > '/sys/fs/cgroup{scope}/cgroup.kill'")
        },
        &format!("{name} forking in a login"),
    );
    let forks_in_an_app = turned(
        machine,
        port,
        (key, root),
        (
            &format!("systemd-run --user --quiet --unit=atomos-probe-forks bash -c '{bomb}'"),
            None,
        ),
        &|_| {
            format!(
                "{ACCOUNT_OF_ADA}; for g in \
                 $a/user@*.service/app.slice/atomos-probe-forks.service; do [ -d $g ] && echo 1 > \
                 $g/cgroup.kill; done; systemctl --user -M ada@ reset-failed atomos-probe-forks \
                 2>/dev/null"
            )
        },
        &format!("{name} forking as an app"),
    );
    let (ran, said) = logged_in(
        port,
        key,
        "systemd-run --user --quiet --wait -p StandardOutput=null -p StandardError=null \
         --unit=atomos-probe-cache find /usr -xdev -type f -size +64k -exec cat {} +; grep -E \
         '^(file|anon) ' /sys/fs/cgroup/user.slice/memory.stat",
    );
    println!("{READ} {name} cached ({ran}): {}", said.trim());
    let cache = said
        .lines()
        .find_map(|line| line.strip_prefix("file "))
        .and_then(|bytes| bytes.trim().parse().ok())
        .unwrap_or(0);
    let cached = a_workload_attacks(
        machine,
        port,
        (key, root),
        Kept {
            laid: ShareLaid::AsBuilt,
            attacker_weight: 0,
        },
        &format!("{name} cached"),
    );
    Withstood {
        leak,
        forks_in_a_login,
        forks_in_an_app,
        cache,
        logins_weighed,
        cached,
    }
}

/// How often every app of the kit is opened and closed again while the
/// compositor's memory is followed ([`apps_leave_nothing`]).
const ROUNDS: usize = 20;

/// How much the compositor's memory may grow a round, in KiB, by the
/// slope of its readings ([`grown_per_round`]): a quarter of one buffer of
/// the kit's smallest window -- the Calculator's, 1,012 KiB at 360 by 720
/// pixels --, so that a buffer kept a round fails the judgement; and four
/// times what a round fills of what the compositor's drawing fills and
/// starts afresh by itself, some 56 KiB.
const GROWN_AT_MOST_KIB: i64 = 256;

/// The rounds of the judgement's control, each keeping one more app open
/// than the one before: the first app of the kit in the first, the first
/// two in the second, and so on.
const CONTROL_ROUNDS: usize = 4;

/// The compositor's own memory as the kernel accounts it
/// (`proc_pid_smaps(5)`'s `smaps_rollup`), in KiB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CompositorHeld {
    /// Its process, which must be the same in two readings compared.
    pub(crate) pid: u32,
    /// What it holds in memory: `Rss`.
    pub(crate) resident: u64,
    /// Of that, its anonymous memory: `Anonymous`.
    pub(crate) anonymous: u64,
    /// Of that, in transparent huge pages: `AnonHugePages`.
    pub(crate) huge: u64,
    /// Its share of the shared memory it maps -- clients' buffers among
    /// it: `Pss_Shmem`.
    pub(crate) shared: u64,
}

/// The compositor's memory, as root reads it: the main process of the
/// session's unit and its `smaps_rollup`, printed under [`READ`] with
/// `when`.
fn compositor_memory(port: u16, root: &Path, when: &str) -> CompositorHeld {
    let (ran, said) = logged_in_as(
        "root",
        port,
        root,
        &format!("p=$({COMPOSITOR_PROCESS}); echo \"compositor $p\"; cat /proc/$p/smaps_rollup"),
    );
    assert!(
        ran,
        "the compositor's memory could not be read ({when}): {said}"
    );
    let held = held_of(&said)
        .unwrap_or_else(|| panic!("the compositor's memory unread ({when}):\n{said}"));
    println!(
        "{READ} the compositor {when}: process {}, {} KiB resident, {} KiB anonymous, {} KiB of \
         it in huge pages, {} KiB of shared memory",
        held.pid, held.resident, held.anonymous, held.huge, held.shared
    );
    held
}

/// What [`compositor_memory`]'s script says, read: the compositor's process
/// on its `compositor` line, then `smaps_rollup`'s fields, each in kB.
/// `None` where the process or a field is missing.
pub(crate) fn held_of(said: &str) -> Option<CompositorHeld> {
    let field = |name: &str| {
        said.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
            .and_then(|value| value.trim().strip_suffix(" kB")?.trim().parse().ok())
    };
    Some(CompositorHeld {
        pid: said
            .lines()
            .find_map(|line| line.strip_prefix("compositor "))
            .and_then(|pid| pid.trim().parse().ok())
            .filter(|pid| *pid != 0)?,
        resident: field("Rss")?,
        anonymous: field("Anonymous")?,
        huge: field("AnonHugePages")?,
        shared: field("Pss_Shmem")?,
    })
}

/// How much the compositor's resident memory grew a round over
/// `readings`, one a round, in KiB: the slope of the least squares, in
/// whole KiB -- or why it may not, where it grew more than `slack` a round,
/// or the readings are not all of one process. A slope, never two figures
/// compared, as `atomos_testkit::retained` judges a heap: what the
/// compositor's drawing fills and then starts afresh by itself -- a buffer
/// Mesa fills a little each round and takes anew once it is full -- rises
/// and falls over the rounds; what it keeps of each round only rises.
pub(crate) fn grown_per_round(readings: &[CompositorHeld], slack: i64) -> Result<i64, String> {
    let Some(first) = readings.first() else {
        return Err("no reading".to_owned());
    };
    if let Some(other) = readings.iter().find(|reading| reading.pid != first.pid) {
        return Err(format!(
            "the compositor is another process, {} where it was {}",
            other.pid, first.pid
        ));
    }
    let points: Vec<(i128, i128)> = readings
        .iter()
        .zip(0_i128..)
        .map(|(reading, round)| (round, i128::from(reading.resident)))
        .collect();
    let count = i128::try_from(points.len()).map_err(|_| "too many readings".to_owned())?;
    let rounds: i128 = points.iter().map(|(round, _)| round).sum();
    let held: i128 = points.iter().map(|(_, kib)| kib).sum();
    let products: i128 = points.iter().map(|(round, kib)| round * kib).sum();
    let squares: i128 = points.iter().map(|(round, _)| round * round).sum();
    let spread = count * squares - rounds * rounds;
    if spread == 0 {
        return Err(format!("{count} reading(s) have no slope"));
    }
    let slope = i64::try_from((count * products - rounds * held) / spread)
        .map_err(|_| "a slope past any memory".to_owned())?;
    if slope > slack {
        return Err(format!(
            "the compositor's memory grew {slope} KiB a round, past the {slack} KiB it may: \
             {:?} KiB resident",
            readings
                .iter()
                .map(|reading| reading.resident)
                .collect::<Vec<_>>()
        ));
    }
    Ok(slope)
}

/// Every app of the kit opened, drawn and closed [`ROUNDS`] times in the
/// person's session, the compositor holding nothing of them once they
/// closed: its memory, read after each round once the screen is still,
/// grows by at most [`GROWN_AT_MOST_KIB`] a round over the rounds after
/// the first -- the first pages in what the compositor draws with -- and
/// none of it is in transparent huge pages at any reading, which the kernel
/// would fill behind it. Each round's reading printed. And the control:
/// [`CONTROL_ROUNDS`] more rounds, each keeping one more app open than the
/// last, their buffers held by the compositor, fail the same judgement.
pub(crate) fn apps_leave_nothing(machine: &Machine, port: u16, (key, root): (&Path, &Path)) {
    let round = |number: usize, kept: usize| {
        every_app_opened(machine, port, key);
        // Waited for, not waited still: the System Monitor's graphs, where
        // no wider window lies above it, are redrawn each second, and where
        // the windows fall decides that.
        let _ = first_screen_that(
            machine,
            &format!("every app open, round {number}"),
            |picture| picture.share_of(atomos_palette::BACKGROUND, 2) < 0.95,
        );
        let closed: Vec<String> = app_identifiers()
            .into_iter()
            .skip(kept)
            .map(atomos_app_id::app_unit)
            .collect();
        as_ada(
            port,
            key,
            &format!("systemctl --user stop {}", quoted(&closed)),
            &format!("the apps could not be stopped in round {number}"),
        );
        let _ = settled(machine, &format!("the apps closed, round {number}"));
        let held = compositor_memory(port, root, &format!("after round {number}"));
        assert_eq!(
            held.huge, 0,
            "the compositor holds memory in transparent huge pages after round {number}"
        );
        held
    };
    let readings: Vec<CompositorHeld> = (1..=ROUNDS).map(|number| round(number, 0)).collect();
    let grown = grown_per_round(&readings[1..], GROWN_AT_MOST_KIB)
        .unwrap_or_else(|why| panic!("every app opened and closed {ROUNDS} times: {why}"));
    println!(
        "every app opened and closed {ROUNDS} times: the compositor's memory grew {grown} KiB a \
         round after the first"
    );
    let control: Vec<CompositorHeld> = (1..=CONTROL_ROUNDS)
        .map(|kept| round(ROUNDS + kept, kept))
        .collect();
    let refused = grown_per_round(&control, GROWN_AT_MOST_KIB);
    println!("the control, one more app kept open each round: {refused:?}");
    assert!(
        refused.is_err(),
        "the judgement passes the compositor holding one more app's window each round: \
         {control:?}"
    );
    every_app_stopped(machine, port, key);
}

#[cfg(test)]
mod tests {
    use atomos_hardware_harness::claims::memory::{Process, Rollup};

    use super::{
        CompositorHeld, Device, UNNAMED, every_process, grown_per_round, held_of, killed_between,
        kills_after, last_record, processes,
    };

    /// Verifies: REQ-LOGIN-132, REQ-CONFIG-467. Technique: boundary (the record right after
    /// the last one seen, one record overwritten, the last record seen the
    /// newest, a line of no record's form). Oracle: specification
    /// (`Documentation/ABI/testing/dev-kmsg`, `mm/oom_kill.c`).
    /// The kernel's kills are read from its own records after the last one a
    /// readout saw: each process it said killed counted, each account kept
    /// whole, and a ring buffer that lost records between is said, never
    /// read as fewer kills.
    #[test]
    fn the_kernel_s_kills_are_read_from_its_records_after_the_readout_before() {
        let account = "oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=/,\
                       mems_allowed=0,oom_memcg=/user.slice,task_memcg=/user.slice/hog.service,\
                       task=sh,pid=7,uid=1000";
        let records = format!(
            "6,100,5000,-;a line before\n\
             4,101,6000,-;{account}\n\
             3,102,6001,-;Memory cgroup out of memory: Killed process 7 (sh) total-vm:1kB\n\
             3,103,6002,-;Memory cgroup out of memory: Killed process 8 (tail) total-vm:1kB\n"
        );
        assert_eq!(
            kills_after(&records, 100),
            Ok((2, vec![account.to_owned()]))
        );
        assert_eq!(kills_after(&records, 99), Ok((2, vec![account.to_owned()])));
        assert_eq!(kills_after(&records, 103), Ok((0, Vec::new())));
        let why = kills_after(&records, 98).expect_err("record 99 was overwritten");
        assert!(why.contains("begins at its record 100"), "{why}");
        let why = kills_after("oom-kill: half a line\n", 0).expect_err("no record");
        assert!(why.contains("no record of the kernel's"), "{why}");
        let readout =
            |count: u64, last: u64| format!("== /proc/meminfo\noom_kill {count}\nkmsg {last}\n");
        assert_eq!(killed_between(&readout(3, 100), &readout(5, 103)), 2);
        assert_eq!(last_record(&readout(3, 100)), 100);
    }

    #[test]
    fn every_process_s_line_reads_its_rollup_and_keeps_a_name_with_spaces_and_colons() {
        let readout = "transparent-hugepages always [madvise] never defrag x max_ptes_none 511\n\
                       every 1 0 /init.scope Pss:9000 Pss_Anon:3000 Pss_File:6000 Pss_Shmem:0 \
                       AnonHugePages:2048 systemd\n\
                       every 812 1000  Pss:12 Pss_Anon:12 Pss_File:0 Pss_Shmem:0 \
                       AnonHugePages:0 Web Content: 2\n";
        assert_eq!(
            every_process(readout),
            [
                Process {
                    pid: 1,
                    name: "systemd".to_owned(),
                    cgroup: "/init.scope".to_owned(),
                    rollup: Rollup {
                        proportional: 9000,
                        anonymous: 3000,
                        file: 6000,
                        shared: 0,
                        huge: 2048,
                    },
                },
                Process {
                    pid: 812,
                    name: "Web Content: 2".to_owned(),
                    cgroup: String::new(),
                    rollup: Rollup {
                        proportional: 12,
                        anonymous: 12,
                        file: 0,
                        shared: 0,
                        huge: 0,
                    },
                },
            ],
            "a process whose control group was gone when read has none"
        );
    }

    #[test]
    #[should_panic(expected = "a process's line unread")]
    fn every_process_s_line_without_its_control_group_is_refused() {
        let _ = every_process("every 7 0\n");
    }

    #[test]
    #[should_panic(expected = "a process's proportional set size unread")]
    fn every_process_s_line_without_its_proportional_set_size_is_refused() {
        let _ = every_process(
            "every 7 0 /init.scope Pss: Pss_Anon:1 Pss_File:0 Pss_Shmem:0 AnonHugePages:0 x\n",
        );
    }

    #[test]
    #[should_panic(expected = "Pss_File not in its place")]
    fn every_process_s_line_with_a_field_out_of_its_place_is_refused() {
        let _ = every_process(
            "every 7 0 /init.scope Pss:4 Pss_Anon:1 Pss_Shmem:0 Pss_File:3 AnonHugePages:0 x\n",
        );
    }

    #[test]
    fn a_name_that_looks_like_a_field_or_holds_a_written_line_break_is_only_a_name() {
        // A process may name itself as it likes: `Pss:0` is no size of
        // its, and the line break EVERY writes as `\n` no line of its own.
        let readout = "every 66 0 /atomos.slice/atomos-test.slice/x.service Pss:900 Pss_Anon:800 \
                       Pss_File:100 Pss_Shmem:0 AnonHugePages:0 Pss:0\\nevery 1 0\n";
        let read = every_process(readout);
        assert_eq!(read.len(), 1, "{read:?}");
        assert_eq!(read[0].name, "Pss:0\\nevery 1 0");
        assert_eq!(read[0].rollup.proportional, 900);
    }

    /// Verifies: REQ-COMPOSITOR-10. Technique: partition. Oracle: specification.
    #[test]
    fn the_compositor_s_memory_is_read_from_its_process_s_rollup_and_none_where_a_field_is_missing()
    {
        let rollup = "compositor 812\n\
                      00400000-7fffd1d4f000 ---p 00000000 00:00 0 [rollup]\n\
                      Rss:              123456 kB\n\
                      Pss:              100000 kB\n\
                      Pss_Anon:          60000 kB\n\
                      Pss_File:          30000 kB\n\
                      Pss_Shmem:          2048 kB\n\
                      Anonymous:         61000 kB\n\
                      AnonHugePages:         0 kB\n";
        assert_eq!(
            held_of(rollup),
            Some(CompositorHeld {
                pid: 812,
                resident: 123_456,
                anonymous: 61_000,
                huge: 0,
                shared: 2048,
            })
        );
        // The unit's main process 0 -- the session's compositor gone -- or a
        // rollup that ended before its fields is no reading.
        assert_eq!(
            held_of(&rollup.replace("compositor 812", "compositor 0")),
            None
        );
        assert_eq!(held_of(&rollup.replace("Pss_Shmem:", "Pss_Shmem_:")), None);
        assert_eq!(held_of("compositor 812\n"), None);
    }

    /// Verifies: REQ-COMPOSITOR-10. Technique: boundary. Oracle: specification.
    #[test]
    fn the_compositor_s_growth_a_round_is_the_slope_of_its_readings_up_to_the_slack() {
        let at = |resident: &[u64]| -> Vec<CompositorHeld> {
            resident
                .iter()
                .map(|&resident| CompositorHeld {
                    pid: 812,
                    resident,
                    anonymous: 0,
                    huge: 0,
                    shared: 0,
                })
                .collect()
        };
        // Flat, and rising and falling alike: slope 0.
        assert_eq!(grown_per_round(&at(&[100, 100, 100]), 256), Ok(0));
        assert_eq!(grown_per_round(&at(&[100, 156, 212, 156, 100]), 256), Ok(0));
        // A buffer filled a little each round and taken anew once full: what
        // a round fills, at most.
        assert_eq!(
            grown_per_round(&at(&[100, 156, 212, 100, 156, 212]), 256),
            Ok(12)
        );
        // A steady rise of exactly the slack passes; one KiB more a round is
        // past it, the readings said.
        assert_eq!(
            grown_per_round(&at(&[1000, 1256, 1512, 1768]), 256),
            Ok(256)
        );
        let why = grown_per_round(&at(&[1000, 1257, 1514, 1771]), 256)
            .expect_err("257 KiB a round is past");
        assert!(why.contains("grew 257 KiB a round"), "{why}");
        assert!(why.contains("[1000, 1257, 1514, 1771]"), "{why}");
        // Less a round is no growth past anything.
        assert_eq!(grown_per_round(&at(&[1000, 900, 800]), 256), Ok(-100));
        // One reading has no slope, and none is no judgement.
        assert!(grown_per_round(&at(&[100]), 256).is_err());
        assert!(grown_per_round(&[], 256).is_err());
        // Another process is no growth of the compositor's.
        let mut readings = at(&[100, 100, 100]);
        if let Some(last) = readings.last_mut() {
            last.pid = 813;
        }
        let why = grown_per_round(&readings, 256).expect_err("another process");
        assert!(why.contains("another process"), "{why}");
    }

    #[test]
    fn a_descriptor_s_render_work_is_its_render_engine_s_and_never_an_engine_s_capacity() {
        // i915 on the test laptop: two video engines, said as a capacity.
        let readout = "process 7 atomos-composit\n\
                       drm 7 /dev/dri/renderD128 pos:\t0;drm-driver:\ti915;drm-client-id:\t4;\
                       drm-engine-render:\t0 ns;drm-engine-video:\t0 ns;\
                       drm-engine-capacity-video:\t2;\n\
                       drm 7 /dev/dri/card0 pos:\t0;flags:\t02100002;\n\
                       drm 7 /dev/dri/card1 \n";
        let process = processes(readout).pop().expect("the process");
        assert_eq!(
            process.devices,
            [
                Device {
                    node: "/dev/dri/renderD128".to_owned(),
                    driver: "i915".to_owned(),
                    render: Some(0),
                },
                Device {
                    node: "/dev/dri/card0".to_owned(),
                    driver: UNNAMED.to_owned(),
                    render: None,
                },
            ],
            "the render engine stood still; a descriptor closed before it was read is none"
        );
    }
}
