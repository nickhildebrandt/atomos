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

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::desktop::{as_ada, the_session_s_apps_run};
use super::login::{logged_in, logged_in_as};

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

/// What the readout prints of each control group, beside its `memory.stat`'s
/// lines of what it holds and what was taken from it.
const COUNTED: &str = "memory.current memory.peak memory.swap.current memory.swap.peak \
                       memory.min memory.low memory.max memory.swap.max memory.events";

/// Everything the kernel says of the memory now, as root reads it: printed
/// under `READ memory <when>`, and answered.
pub(crate) fn readout(port: u16, root: &Path, when: &str) -> String {
    let script = format!(
        "for f in /proc/meminfo /proc/pressure/memory /sys/block/zram0/mm_stat; do echo \"== $f\"; \
         cat \"$f\"; done; cd /sys/fs/cgroup || exit 1; for g in system.slice user.slice \
         user.slice/user-*.slice user.slice/user-*.slice/session-*.scope \
         user.slice/user-*.slice/user@*.service user.slice/user-*.slice/user@*.service/*.slice \
         system.slice/*.service system.slice/*.slice system.slice/*.slice/*.service; do [ -d \"$g\" ] || continue; printf '== %s' \"$g\"; for f in \
         {COUNTED}; do printf ' %s=' \"${{f#memory.}}\"; tr '\\n ' ',:' < \"$g/$f\"; done; echo; \
         grep -E '^(anon|file|shmem|kernel|swapcached|pgscan|pgsteal|pgmajfault)(_[a-z]+)? ' \
         \"$g/memory.stat\" | tr '\\n' ' '; echo; done"
    );
    let (ran, said) = logged_in_as("root", port, root, &script);
    assert!(ran, "the memory could not be read ({when}): {said}");
    for line in said.lines() {
        println!("{READ} {when}: {line}");
    }
    said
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

/// Who the person's session is: the compositor's process, which the
/// session's unit names, and each app's, which its own does.
fn the_session_s_processes(port: u16, key: &Path, root: &Path, units: &[String]) -> Vec<String> {
    let (ran, compositor) = logged_in_as(
        "root",
        port,
        root,
        "systemctl show --value -p MainPID atomos-desktop.service",
    );
    assert!(
        ran,
        "the compositor's process could not be read: {compositor}"
    );
    let apps = as_ada(
        port,
        key,
        &format!(
            "systemctl --user show --value -p MainPID {}",
            units.join(" ")
        ),
        "the apps' processes could not be read",
    );
    // systemctl parts each unit's from the next by an empty line.
    let pids: Vec<&str> = apps.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(pids.len(), units.len(), "{units:?}: {apps}");
    let mut out = vec![format!("compositor {}", compositor.trim())];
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
    assert_eq!(
        event(&after, "system.slice", "oom_kill"),
        event(&before, "system.slice", "oom_kill"),
        "a service was killed"
    );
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
/// killed.
pub(crate) fn a_second_account_meets_its_own_bound(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    let units = the_session_s_apps_run(machine, port, key);
    let session = the_session_s_processes(port, key, root, &units);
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
    assert!(
        !kills.is_empty(),
        "nothing was killed ({stopped}):\n{}",
        tail(&plain(&machine.said()))
    );
    assert!(
        kills.iter().all(|kill| {
            kill.contains("constraint=CONSTRAINT_MEMCG")
                && kill.contains("oom_memcg=/user.slice/user-0.slice,")
                && kill.contains(&format!("/{ACCOUNT_HOG},"))
        }),
        "the kernel killed other than the second account's program, at its account's \
         bound:\n{}",
        kills.join("\n")
    );
    assert!(
        event(&after, "user.slice/user-0.slice", "oom_kill")
            > event(&before, "user.slice/user-0.slice", "oom_kill"),
        "the account's own bound killed nothing"
    );
    assert_eq!(
        event(&after, "system.slice", "oom_kill"),
        event(&before, "system.slice", "oom_kill"),
        "a service was killed"
    );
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
    let session = the_session_s_processes(port, key, root, &units);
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
    assert!(
        cgroup_number(&after, "user.slice", "swap.peak")
            > cgroup_number(&before, "user.slice", "swap.peak"),
        "nothing of the logins went to swap before the kill"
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
    assert_eq!(
        event(&after, "system.slice", "oom_kill"),
        event(&before, "system.slice", "oom_kill"),
        "a service was killed"
    );
    let held = cgroup_number(&before, "system.slice", "current");
    let kept = cgroup_number(&after, "system.slice", "current");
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
