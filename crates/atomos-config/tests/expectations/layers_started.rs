// SPDX-License-Identifier: Apache-2.0

//! The base's start judged by the time its machine ran, never by the time
//! a host that did not run it took away (REQ-BOOT-244): the prelude's
//! `spawns` over a stand-in of the kernel's accounting, and a claim out of
//! its time reading what its unended start waits on, and who holds the
//! console it waits for.

use atomos_test_world::answer::{HOSTED, Taken};

use super::floor_prelude;

/// Verifies: REQ-BOOT-244. Technique: partition, fault-injection. Oracle:
/// specification, and proc(5): `/proc/uptime`'s first field the machine's
/// clock in seconds, each `cpu<n>` line of `/proc/stat` that processor's
/// accounted time in ticks of `getconf CLK_TCK`, user, nice, system, idle,
/// iowait, irq, softirq and steal first.
#[test]
fn the_base_s_start_is_given_its_time_in_the_time_its_machine_ran() {
    // The keeper's breaking run of 2026-12-29: the machine's processor stood
    // still 40 seconds, its host's, and the base's start failed with 19.6 of
    // its 20 seconds so gone. The prelude's `spawns`, given two seconds
    // here, over a start stood in for by a `systemd-run` that ends when it
    // is told, and the machine's clock and accounting stood in for as the
    // kernel says them, which the start rewrites a second at a time -- so
    // that a test host's own standstill does not reach them. Partitions: a
    // start within its time; one that never ends while the machine ran; one
    // that ends after a standstill longer than its time and within its time
    // of the machine's running; one slower than its time even with the
    // standstill taken off, which says the standstill as it fails; a
    // standstill of one processor while the other was accounted idle, which
    // is no standstill of the machine; the same where the other had lost
    // time before the start, which is no standstill either; the standstill
    // that held on a guest, on a machine's own hardware, where the clock
    // counts (decision 0152 as amended 2026-12-29); a start that fails at
    // once. Each waited at least as long as its time gives it: the
    // least, as load only lengthens a wait (§5d rule 45).
    let prelude = floor_prelude();
    // The machine at 100 seconds, each processor accounted 100 of them; or
    // the second 70 of them, 30 lost before the start.
    let one = accounted(&[(10_000, 0)]);
    let two = accounted(&[(10_000, 0), (10_000, 0)]);
    let behind = accounted(&[(10_000, 0), (7_000, 0)]);
    // 30 seconds on the clock, the machine run all of them, a second at a
    // time.
    let running: Vec<_> = (1..=30)
        .map(|second| (100 + second, accounted(&[(10_000 + 100 * second, 0)])))
        .collect();
    let failed = "stuck\nfailed\n";
    // What the test daemon tells the claim of its machine: a guest, and a
    // machine's own hardware (decision 0152 as amended 2026-12-29 by
    // hosttaken).
    let (guest, hardware) = ("1", "0");
    let stood = format!("{}held\n", noted(0, 29_000, 29_000));
    let slower = format!("{}stuck\nfailed\n", noted(0, 27_500, 27_500));
    let stolen = format!("{}held\n", noted(10_000, 19_000, 29_000));
    for (partition, kind, before, steps, takes, ends, said, least) in [
        (
            "within its time",
            guest,
            &one,
            vec![],
            "0.2",
            0,
            "held\n",
            0.2,
        ),
        ("never ending", guest, &one, running, "0", 0, failed, 2.0),
        (
            // 30 seconds on the clock, one of them run: 29 stood still.
            "ended after a standstill",
            guest,
            &one,
            vec![(130, accounted(&[(10_100, 0)]))],
            "3",
            0,
            stood.as_str(),
            4.0,
        ),
        (
            // 30 seconds on the clock, 2.5 of them run.
            "slower than its time beside a standstill",
            guest,
            &one,
            vec![(130, accounted(&[(10_250, 0)]))],
            "30",
            0,
            slower.as_str(),
            2.0,
        ),
        (
            // 30 seconds on the clock, one of them run and ten its host's
            // steal: the steal is taken off as well, and said apart.
            "ended after a standstill, part of it steal",
            guest,
            &one,
            vec![(130, "cpu0 10100 0 0 0 0 0 0 1000 0 0\n".to_owned())],
            "3",
            0,
            stolen.as_str(),
            4.0,
        ),
        (
            // The second processor accounted idle all 30 seconds.
            "one processor idle beside one stood still",
            guest,
            &two,
            vec![(130, accounted(&[(10_100, 0), (10_000, 3_000)]))],
            "30",
            0,
            failed,
            2.0,
        ),
        (
            // The second processor ran all 30 seconds, having lost 30
            // before: the machine as a whole lost none of the start's.
            "one processor behind before the start, run all of it",
            guest,
            &behind,
            vec![(130, accounted(&[(10_100, 0), (10_000, 0)]))],
            "30",
            0,
            failed,
            2.0,
        ),
        (
            // The same standstill on a machine's own hardware, which no
            // host stops: the clock counts, and the start is over its time.
            "a standstill on the machine's own hardware",
            hardware,
            &one,
            vec![(130, accounted(&[(10_100, 0)]))],
            "3",
            0,
            failed,
            2.0,
        ),
        ("failed at once", guest, &one, vec![], "0", 1, failed, 0.0),
    ] {
        let (printed, took) = started_over(&prelude, kind, before, &steps, (takes, ends));
        assert_eq!(printed, said, "{partition}");
        assert!(
            took >= std::time::Duration::from_secs_f64(least),
            "{partition}: {took:?}, less than {least} s"
        );
    }
}

/// Verifies: REQ-BOOT-214. Technique: partition, fault-injection. Oracle:
/// specification, and bash(1): a trapped signal ends a `read -t` and runs
/// its trap.
#[test]
fn a_claim_out_of_its_time_reads_what_its_unended_start_waits_on() {
    // The loaded run of measurement 0520: a claim whose own time ended
    // while the base's start was outstanding -- 202 seconds of it stood
    // still -- said only how far its attacker came, and nothing of what the
    // start waited on. Partitions: the claim's `TERM` while a start waits,
    // which reads it once (`stuck`) before the claim ends as out of its
    // time; the same `TERM` with no start outstanding, which reads nothing.
    let prelude = floor_prelude();
    for (partition, asked, said) in [
        ("a start outstanding", "spawns", "stuck\n"),
        ("no start outstanding", "read -r -t 5 _ <> <(:)", ""),
    ] {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let proc = at.join("proc");
        std::fs::create_dir_all(&proc).expect("the stand-in's proc");
        // A machine at a standstill throughout: the start's time never
        // runs out, and only the claim's own end can end its wait.
        std::fs::write(proc.join("uptime"), "100.00 90.00\n").expect("its clock");
        std::fs::write(proc.join("stat"), "cpu0 10000 0 0 0 0 0 0 0 0 0\n")
            .expect("its accounting");
        atomos_testkit::executable::write(
            at.join("systemd-run"),
            "#!/bin/sh\nexec sleep 5 2>/dev/null\n",
            0o755,
        );
        let ran = atomos_testkit::run::command("bash")
            .args([
                "-c",
                &format!(
                    "{prelude}trap - EXIT; noted() {{ :; }}; stuck() {{ echo stuck; }}; \
                     per_second=100; proc_root={}; {{ read -r -t 1 _ <> <(:); kill -TERM $$; }} & \
                     {asked}; echo ended",
                    proc.display()
                ),
            ])
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    at.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .env(HOSTED, "1")
            .output()
            .expect("bash runs");
        assert_eq!(ran.status.code(), Some(124), "{partition}: {ran:?}");
        assert_eq!(String::from_utf8_lossy(&ran.stdout), said, "{partition}");
    }
}

/// Verifies: REQ-BOOT-244. Technique: partition of what the test daemon
/// told the claim of its machine -- nothing, a word that is neither.
/// Oracle: decision 0152 as amended 2026-12-29 by hosttaken: the daemon's
/// is the one judgement of whether the machine is a virtual one, and a
/// claim never judges it again; a claim not told fails saying so.
#[test]
fn a_claim_the_test_daemon_did_not_tell_of_its_machine_fails_saying_so() {
    let prelude = floor_prelude();
    let directory = tempfile::tempdir().expect("a directory");
    let proc = directory.path().join("proc");
    std::fs::create_dir_all(&proc).expect("the stand-in's proc");
    std::fs::write(proc.join("uptime"), "100.00 90.00\n").expect("its clock");
    std::fs::write(proc.join("stat"), "cpu0 10000 0 0 0 0 0 0 0 0 0\n").expect("its accounting");
    for told in [None, Some("yes")] {
        let mut bash = atomos_testkit::run::command("bash");
        bash.env_remove(HOSTED).args([
            "-c",
            &format!(
                "{prelude}trap - EXIT; noted() {{ echo \"noted: $*\"; }}; per_second=100; \
                 proc_root={}; run_time; ran_since \"$run_at\"; echo unreached",
                proc.display()
            ),
        ]);
        if let Some(told) = told {
            bash.env(HOSTED, told);
        }
        let ran = bash.output().expect("bash runs");
        let why = format!(
            "the test daemon did not say whether the machine is a virtual one: {HOSTED} is '{}', \
             not 1 or 0",
            told.unwrap_or_default()
        );
        assert_eq!(ran.status.code(), Some(1), "{told:?}: {ran:?}");
        assert_eq!(
            String::from_utf8_lossy(&ran.stdout),
            format!("{why}\nnoted: failed: {why}\n"),
            "{told:?}"
        );
    }
}

/// Verifies: REQ-BOOT-214. Technique: partition. Oracle: proc(5): a
/// task's `fd/` links to what it holds open, `status`'s `State:`, its
/// cgroup v2 line `0::<path>`, `wchan`, `schedstat` and kernel `stack`; and
/// the kernel's `/sys/class/tty/console/active`, the lines the console is.
#[test]
fn a_start_in_the_base_that_does_not_end_names_who_holds_the_console_and_who_waits_in_it() {
    // Cut 7's breaking runs (row a6d8a88fd1): PID 1, the journal and the
    // start each waited in `tty_open` (at `tty_mutex`), and nothing said
    // who held it. The prelude's `consoles_held` over a machine stood
    // in for. Partitions: a task waiting in the terminal's code; one holding
    // a line the kernel says is the console, and one holding `/dev/console`
    // itself, each named by what it holds; one in the serial driver's code
    // with nothing open; one holding only `/dev/null` and waiting elsewhere,
    // and one gone between the listing and its reading, neither named but
    // both read.
    let named = [
        (
            "1",
            "systemd",
            "",
            "D (disk sleep)",
            "/init.scope",
            TTY_OPEN,
        ),
        (
            "317",
            "systemd-journal",
            "ttyS0",
            "R (running)",
            "/system.slice/systemd-journald.service",
            "[<0>] n_tty_write+0x3c1/0x520\n",
        ),
        (
            "4021",
            "16",
            "console",
            "R (running)",
            "/workload.slice/atomos-attack-4.service",
            "[<0>] tty_buffer_flush+0x2b/0xa0\n[<0>] tty_release+0x104/0x530\n",
        ),
        (
            "4022",
            "bash",
            "null",
            "S (sleeping)",
            "/workload.slice/atomos-attack-1.service",
            "[<0>] do_wait+0x5e/0xf0\n",
        ),
        (
            "4023",
            "kworker/0:1",
            "",
            "D (disk sleep)",
            "/",
            "[<0>] uart_wait_until_sent+0x9c/0x130\n",
        ),
    ];
    let mut tasks: Vec<_> = named
        .iter()
        .map(|&(pid, comm, holds, state, group, stack)| Task {
            wchan: if pid == "1" {
                "tty_lock_interruptible"
            } else {
                ""
            },
            holds: (!holds.is_empty()).then_some(holds),
            ..Task::new(pid, comm, state, group, stack)
        })
        .collect();
    tasks.push(Task::gone("77"));
    let read = named
        .iter()
        .filter(|(pid, ..)| *pid != "4022")
        .map(|(pid, comm, holds, state, group, stack)| {
            let why = if holds.is_empty() {
                "in the console's code".to_owned()
            } else {
                format!("holding {holds}")
            };
            let wchan = if *pid == "1" {
                "tty_lock_interruptible"
            } else {
                "nothing"
            };
            format!(
                " | {pid} {comm} ({why}) [{state}] in {group}, waiting in {wchan}, ran and \
                 waited 8000 2000 12: {}",
                stack.trim_end().replace('\n', "; ")
            )
        })
        .collect::<Vec<_>>()
        .concat();
    assert_eq!(
        held_over(&tasks, ""),
        format!("the console's holders and tasks in its code: 4 of 6 tasks read{read}\n")
    );
}

/// Verifies: REQ-BOOT-214. Technique: boundary. Oracle: specification.
#[test]
fn the_console_s_holders_are_named_twelve_at_most_in_8_kib_and_in_their_time() {
    // Fourteen waiting: twelve named, every one counted.
    let many: Vec<_> = (100..114)
        .map(|pid| {
            Task::new(
                &pid.to_string(),
                "systemd-run",
                "D (disk sleep)",
                "/",
                TTY_OPEN,
            )
        })
        .collect();
    let said = held_over(&many, "");
    assert!(
        said.starts_with("the console's holders and tasks in its code: 14 of 14 tasks read | 100 "),
        "{said}"
    );
    assert_eq!(said.matches(" | ").count(), 12, "{said}");
    assert!(
        said.contains(" | 111 ") && !said.contains(" | 112 "),
        "{said}"
    );
    // Stacks past every bound: what the tasks are ends at 8 KiB.
    let deep = "[<0>] tty_open+0x195/0x4a0\n".repeat(200);
    let deep: Vec<_> = (100..103)
        .map(|pid| {
            Task::new(
                &pid.to_string(),
                "systemd-run",
                "D (disk sleep)",
                "/",
                &deep,
            )
        })
        .collect();
    let said = held_over(&deep, "");
    let named = said
        .strip_prefix("the console's holders and tasks in its code: 3 of 3 tasks read")
        .and_then(|rest| rest.strip_suffix('\n'))
        .expect("one note");
    assert_eq!(named.len(), 8192, "{named}");
    // A reading given no time reads no task.
    assert_eq!(
        held_over(&many, "console_within=0; "),
        "the console's holders and tasks in its code: 0 of 0 tasks read | the reading cut after \
         0 seconds\n"
    );
}

/// A kernel stack waiting at the terminal's lock to open it.
const TTY_OPEN: &str = "[<0>] tty_lock_interruptible+0x36/0x80\n[<0>] tty_open+0x245/0x5f0\n";

/// A task of a machine stood in for, as `/proc/<pid>` says it.
struct Task {
    pid: String,
    comm: String,
    state: String,
    group: String,
    stack: String,
    wchan: &'static str,
    holds: Option<&'static str>,
    gone: bool,
}

impl Task {
    /// A task by its number, name, state, group and kernel stack, holding
    /// nothing open and waiting in nothing the kernel names.
    fn new(pid: &str, comm: &str, state: &str, group: &str, stack: &str) -> Self {
        Self {
            pid: pid.to_owned(),
            comm: comm.to_owned(),
            state: state.to_owned(),
            group: group.to_owned(),
            stack: stack.to_owned(),
            wchan: "",
            holds: None,
            gone: false,
        }
    }

    /// A task gone between `/proc`'s listing and its reading: its
    /// directory and nothing in it.
    fn gone(pid: &str) -> Self {
        Self {
            gone: true,
            ..Self::new(pid, "", "", "", "")
        }
    }
}

/// What the prelude's `consoles_held` noted over `tasks` -- the console
/// `/dev/console`, and `tty0` and `ttyS0` as the kernel says it is, each a
/// file of a stand-in `/dev` beside `null` -- `before` said first.
fn held_over(tasks: &[Task], before: &str) -> String {
    let prelude = super::floor_prelude();
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let (proc, sys, dev) = (at.join("proc"), at.join("sys"), at.join("dev"));
    std::fs::create_dir_all(sys.join("console")).expect("the stand-in's sys");
    std::fs::write(sys.join("console/active"), "tty0 ttyS0\n").expect("the console's lines");
    std::fs::create_dir_all(&dev).expect("the stand-in's dev");
    for device in ["console", "tty0", "ttyS0", "null"] {
        std::fs::write(dev.join(device), "").expect("a device");
    }
    for task in tasks {
        let dir = proc.join(&task.pid);
        std::fs::create_dir_all(&dir).expect("a task");
        if task.gone {
            continue;
        }
        for (file, said) in [
            ("comm", format!("{}\n", task.comm)),
            (
                "status",
                format!("Name:\t{}\nState:\t{}\n", task.comm, task.state),
            ),
            ("cgroup", format!("0::{}\n", task.group)),
            ("wchan", task.wchan.to_owned()),
            ("schedstat", "8000 2000 12\n".to_owned()),
            ("stack", task.stack.clone()),
        ] {
            std::fs::write(dir.join(file), said).expect("what the task is");
        }
        if let Some(held) = task.holds {
            std::fs::create_dir_all(dir.join("fd")).expect("its descriptors");
            std::os::unix::fs::symlink(dev.join(held), dir.join("fd/3")).expect("one held");
        }
    }
    let script = prelude
        .replace("/proc/", &format!("{}/", proc.display()))
        .replace("/sys/class/tty/", &format!("{}/", sys.display()))
        .replace("\"/dev/$name\"", &format!("\"{}/$name\"", dev.display()));
    let ran = atomos_testkit::run::command("bash")
        .args([
            "-c",
            &format!("{script}trap - EXIT; noted() {{ echo \"$*\"; }}; {before}consoles_held"),
        ])
        .env("LC_ALL", "C")
        .output()
        .expect("bash runs");
    assert!(ran.status.success(), "{ran:?}");
    String::from_utf8_lossy(&ran.stdout).into_owned()
}

/// The processors' accounting, in ticks of a hundredth of a second, each
/// line's fields but the first's zero.
fn accounted(ticks: &[(u32, u32)]) -> String {
    ticks
        .iter()
        .enumerate()
        .map(|(processor, (busy, idle))| format!("cpu{processor} {busy} 0 0 {idle} 0 0 0 0 0 0\n"))
        .collect::<Vec<_>>()
        .concat()
}

/// The note of a standstill taken off the base's start's two seconds: what
/// the host took, `steal` and `unaccounted`, in the test daemon's own
/// words, and how much of it the start's time did not count, `uncounted`.
fn noted(steal: u64, unaccounted: u64, uncounted: u64) -> String {
    let took = Taken { steal, unaccounted }.said();
    format!("noted: {took}; of that, the base's start's 2 seconds do not count {uncounted} ms\n")
}

/// What the prelude `prelude`'s `spawns` said, given two seconds, over a
/// start stood in for by a `systemd-run` that sleeps `takes` seconds and
/// then ends with `ends` (or ends at once with it, where it is not 0), and
/// how long it took, the test daemon telling it whether its machine is a
/// virtual one as `kind` says, on a stand-in of `/proc/uptime` and
/// `/proc/stat`: at
/// 100 seconds with `before` at first, and rewritten by the start a second
/// apart to each of `steps` -- the clock's seconds and the processors'
/// accounting -- before it sleeps: the accounting first, so that a reading
/// between the two never finds the clock ahead of it, a standstill that was
/// not.
fn started_over(
    prelude: &str,
    kind: &str,
    before: &str,
    steps: &[(u32, String)],
    (takes, ends): (&str, u8),
) -> (String, std::time::Duration) {
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let proc = at.join("proc");
    std::fs::create_dir_all(&proc).expect("the stand-in's proc");
    std::fs::write(proc.join("uptime"), "100.00 90.00\n").expect("its clock");
    std::fs::write(proc.join("stat"), before).expect("its accounting");
    let rewritten = steps
        .iter()
        .map(|(uptime, stat)| {
            format!(
                "sleep 1\nprintf '{stat}' > \"{proc}/stat.new\" && mv \"{proc}/stat.new\" \
                 \"{proc}/stat\"\nprintf '{uptime}.00 90.00\\n' > \"{proc}/uptime.new\" && mv \
                 \"{proc}/uptime.new\" \"{proc}/uptime\"\n",
                proc = proc.display()
            )
        })
        .collect::<Vec<_>>()
        .concat();
    let ending = if ends == 0 {
        format!("exec sleep {takes}")
    } else {
        format!("exit {ends}")
    };
    atomos_testkit::executable::write(
        at.join("systemd-run"),
        format!("#!/bin/sh\n{rewritten}{ending}\n"),
        0o755,
    );
    let began = std::time::Instant::now();
    let ran = atomos_testkit::run::command("bash")
        .args([
            "-c",
            &format!(
                "{prelude}trap - EXIT; noted() {{ echo \"noted: $*\"; }}; stuck() {{ echo \
                 stuck; }}; per_second=100; proc_root={}; started_within=2; if spawns; then echo \
                 held; else echo failed; fi",
                proc.display()
            ),
        ])
        .env(
            "PATH",
            format!(
                "{}:{}",
                at.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .env(HOSTED, kind)
        .output()
        .expect("bash runs");
    assert!(ran.status.success(), "{ran:?}");
    (
        String::from_utf8_lossy(&ran.stdout).into_owned(),
        began.elapsed(),
    )
}
