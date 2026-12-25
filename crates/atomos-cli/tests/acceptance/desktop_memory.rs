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
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_hardware_harness::claims::{gpu, memory};
use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::desktop::{as_ada, quoted, the_session_s_apps_run};
use super::login::{HeldLogin, logged_in, logged_in_as};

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

/// What the readout prints of each control group, beside its `memory.stat`'s
/// lines of what it holds and what was taken from it.
const COUNTED: &str = "memory.current memory.peak memory.swap.current memory.swap.peak \
                       memory.min memory.low memory.max memory.swap.max memory.events";

/// Everything the kernel says of the memory now, as root reads it: printed
/// under `READ memory <when>`, and answered. Beside the control groups,
/// [`KERNEL`]'s lines, [`RENDER_NODES`]'s, the compositor's process
/// ([`COMPOSITOR_PROCESS`]), and every process of the logins and the
/// person's session as [`PROCESS`] says it.
pub(crate) fn readout(port: u16, root: &Path, when: &str) -> String {
    let script = format!(
        "for f in /proc/meminfo /proc/pressure/memory /sys/block/zram0/mm_stat; do echo \"== $f\"; \
         cat \"$f\"; done; cd /sys/fs/cgroup || exit 1; for g in system.slice user.slice \
         user.slice/user-*.slice user.slice/user-*.slice/session-*.scope \
         user.slice/user-*.slice/user@*.service user.slice/user-*.slice/user@*.service/*.slice \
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
    /// Its driver; [`UNNAMED`] where the `fdinfo` names none: a driver
    /// that keeps no statistics, as bochs-drm, a display's alone, does.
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
fn device(fdinfo: &str, line: &str) -> Option<Device> {
    if fdinfo.trim().is_empty() {
        return None;
    }
    match gpu::read(&fdinfo.replace(';', "\n")) {
        Ok(client) => Some(Device {
            render: gpu::render(&client).map(|(_, work)| work),
            driver: client.driver,
        }),
        Err(gpu::Error::NoDriver) => Some(Device {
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
                let fdinfo = line.splitn(4, ' ').nth(3).unwrap_or_default();
                process.devices.extend(device(fdinfo, line));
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
fn event(readout: &str, group: &str, event: &str) -> u64 {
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
fn events_between(before: &str, after: &str, group: &str, name: &str) -> (u64, u64) {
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

/// The kernel's lines of what it killed, out of memory, after the first
/// `before` lines of what the machine said: once there is one, and no more
/// came for three seconds. The serial console is slower than the login the
/// kill ended -- the kernel writes its account of the memory first, line by
/// line, and the kill's own line last -- so what the machine said when the
/// login came back may not hold it yet.
fn kills_since(machine: &Machine, before: usize) -> Vec<String> {
    let read = || -> Vec<String> {
        plain(&machine.said())
            .lines()
            .skip(before)
            .filter(|line| line.contains("oom-kill:"))
            .map(str::to_owned)
            .collect()
    };
    let until = Instant::now() + Timeout::Start.duration();
    let mut kills = read();
    loop {
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the kernel's oom-kill lines on the serial console, read again every three seconds until none come; the event it should wait on instead: the serial log's growth, told by inotify's IN_MODIFY on the file QEMU writes the console to, each growth read once"
        )]
        std::thread::sleep(Duration::from_secs(3));
        let now = read();
        if (!now.is_empty() && now.len() == kills.len()) || Instant::now() >= until {
            return now;
        }
        kills = now;
    }
}

/// The memory of a desktop machine after its session's work -- hostile
/// clients, every app drawn, an alarm, two apps arranged: read out under
/// `READ memory <when>`, the pressure included, and no process killed for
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
fn lines_said(machine: &Machine) -> usize {
    plain(&machine.said()).lines().count()
}

/// The person's session -- the compositor and every app of the kit -- kept
/// whole through an SSH login of her own that fills its `/tmp`, `/var/tmp`
/// and `/dev/shm`: the login is killed at its fifth, inside its own scope
/// and nowhere else, and the session's processes are the ones they were.
pub(crate) fn a_login_that_fills_memory_leaves_the_session(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    let units = the_session_s_apps_run(machine, port, key);
    let session = the_session_s_processes(port, key, root, &units);
    let before = readout(port, root, "all apps running");
    let said_before = lines_said(machine);

    // Each directory a tenth of the memory, all three past the fifth a login
    // holds: killed, it alone. The login says its own scope first, which
    // every kill must be inside.
    let (_, filled) = logged_in(
        port,
        key,
        "echo \"scope $(sed 's/^0:://' /proc/self/cgroup)\"; for d in /tmp /var/tmp /dev/shm; do \
         head -c 400M /dev/urandom > $d/fill; done; echo survived",
    );
    assert!(!filled.contains("survived"), "{filled}");
    let scope = filled
        .lines()
        .find_map(|line| line.strip_prefix("scope "))
        .filter(|scope| scope.starts_with("/user.slice/") && scope.contains("/session-"))
        .unwrap_or_else(|| panic!("the login did not say its scope: {filled}"))
        .to_owned();
    let kills = kills_since(machine, said_before);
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
    let after = readout(port, root, "after a login filled its directories");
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
pub(crate) fn a_second_account_meets_its_own_bound(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    let units = the_session_s_apps_run(machine, port, key);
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
    let kills = kills_since(machine, said_before);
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
/// keep what they held.
pub(crate) fn a_program_of_the_session_meets_the_logins_bound(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    let units = the_session_s_apps_run(machine, port, key);
    every_part_drawn(machine);
    let session = the_session_s_processes(port, key, root, &units);
    let sizes = logged_in_as(
        "root",
        port,
        root,
        "for pid in $(systemctl show --value -p MainPID atomos-desktop.service \
         atomos-shell-panel.service atomos-shell-overview.service atomos-shell-switcher.service) \
         $(cat /sys/fs/cgroup/user.slice/user-*.slice/user@*.service/app.slice/*/cgroup.procs); \
         do echo \"$pid $(cat /proc/$pid/comm) $(cat /proc/$pid/oom_score_adj) \
         $(cat /proc/$pid/oom_score) $(grep VmRSS /proc/$pid/status)\"; done",
    )
    .1;
    // Each with its size when the program begins: pid, name, weight, the
    // kernel's score of it, its resident set.
    println!("READ memory the session's processes as the program begins\n{sizes}");
    let uid = as_ada(port, key, "id -u", "ada's id could not be read");
    let uid = uid.trim();
    let before = readout(port, root, "before the session's program grows");
    let said_before = lines_said(machine);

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
    // machine has.
    let until = Instant::now() + Timeout::Scenario.duration();
    let ended = loop {
        // A login refused or cut off under the pressure says nothing of the
        // program: asked again.
        let (asked, state) = logged_in(
            port,
            key,
            &format!("systemctl --user show -p ActiveState -p Result {HOG}"),
        );
        let ended = state
            .lines()
            .filter_map(|line| line.strip_prefix("ActiveState="))
            .any(|active| active != "active" && active != "activating");
        if asked && ended {
            break state;
        }
        assert!(
            Instant::now() < until,
            "the session's program still runs:\n{}",
            tail(&plain(&machine.said()))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the session's program's unit ended, asked over ssh every two seconds; the event it should wait on instead: the unit's PropertiesChanged on the bus, watched by one busctl monitor over a single ssh session"
        )]
        std::thread::sleep(Duration::from_secs(2));
    };
    let after = readout(port, root, "after the session's program was stopped");
    let _ = logged_in(port, key, &format!("systemctl --user reset-failed {HOG}"));
    assert!(
        ended.lines().any(|line| line == "Result=oom-kill"),
        "the session's program ended other than killed for its memory: {ended}"
    );
    // At the logins' bound: `user.slice`'s, or the person's account's, which
    // holds as much -- whichever of the two the program's last page met.
    let kills = kills_since(machine, said_before);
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
/// and Tab and let go, each step waited for on the screen.
fn every_part_drawn(machine: &Machine) {
    use atomos_testkit::screen::Region;

    use super::desktop::first_screen_that;
    use super::desktop_overview::SWITCHER_LIST;
    let shown = |what: &str, colour: [u8; 3], share: f64, more: bool| {
        first_screen_that(machine, what, |now| {
            (now.share_of(colour, 2) > share) == more
        });
    };
    // The overview is judged at the screen's left edge, which the desktop's
    // background covers wholly and the open overview's own colour as wholly:
    // that colour, `#222226`, is a dark window's too, and which of the
    // session's windows lies on top is the order they came in.
    let edge = Region {
        left: 0,
        top: 100,
        right: 63,
        bottom: 700,
    };
    let edged = |what: &str, colour: [u8; 3]| {
        first_screen_that(machine, what, |now| {
            now.part(edge).share_of(colour, 2) > 0.99
        });
    };
    machine
        .press(&["meta_l"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    edged("the overview open", atomos_palette::BACKDROP);
    machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    edged("the overview left", atomos_palette::BACKGROUND);
    let mut qmp = machine.monitor().expect("QMP");
    for (key, down) in [("alt", true), ("tab", true), ("tab", false)] {
        atomos_testkit::screen::hold(&mut qmp, key, down)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    // The monitor takes one client at a time: the screen is looked at
    // through a connection of its own.
    drop(qmp);
    shown("the switcher's list", SWITCHER_LIST, 0.01, true);
    let mut qmp = machine.monitor().expect("QMP");
    atomos_testkit::screen::hold(&mut qmp, "alt", false)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drop(qmp);
    shown("the switcher's list gone", SWITCHER_LIST, 0.01, false);
}

#[cfg(test)]
mod tests {
    use atomos_hardware_harness::claims::memory::{Process, Rollup};

    use super::{Device, UNNAMED, every_process, processes};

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
                    driver: "i915".to_owned(),
                    render: Some(0),
                },
                Device {
                    driver: UNNAMED.to_owned(),
                    render: None,
                },
            ],
            "the render engine stood still; a descriptor closed before it was read is none"
        );
    }
}
