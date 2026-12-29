// SPDX-License-Identifier: Apache-2.0

//! The base's start judged by the time its machine ran, never by the time
//! a host that did not run it took away (REQ-BOOT-244): the prelude's
//! `spawns` over a stand-in of the kernel's accounting, and a claim out of
//! its time reading what its unended start waits on.

use super::{POOLED, PRELUDE_ENDS, layered, script_in};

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
    let claims = layered(POOLED);
    let floor = script_in(&claims, "layers:floor");
    let prelude = floor
        .split_once(PRELUDE_ENDS)
        .map(|(prelude, _)| format!("{prelude}{PRELUDE_ENDS}"))
        .expect("the prelude's words");
    // The processors' accounting, in ticks of a hundredth of a second, each
    // line's fields but the first's zero.
    let accounted = |ticks: &[(u32, u32)]| {
        ticks
            .iter()
            .enumerate()
            .map(|(processor, (busy, idle))| {
                format!("cpu{processor} {busy} 0 0 {idle} 0 0 0 0 0 0\n")
            })
            .collect::<Vec<_>>()
            .concat()
    };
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
    // The processor's flags as the kernel lists them: a guest's, which
    // CPUID's hypervisor bit adds, and a machine's own hardware's.
    let guest = "processor\t: 0\nflags\t\t: fpu vme de pse tsc msr hypervisor lahf_lm\n\n";
    let hardware = "processor\t: 0\nflags\t\t: fpu vme de pse tsc msr lahf_lm\n\n";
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
            "noted: the machine stood still 29000 ms of the base's start, its processors not \
             run by its host, which its 2 seconds do not count\nheld\n",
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
            "noted: the machine stood still 27500 ms of the base's start, its processors not \
             run by its host, which its 2 seconds do not count\nstuck\nfailed\n",
            2.0,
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
    let claims = layered(POOLED);
    let floor = script_in(&claims, "layers:floor");
    let prelude = floor
        .split_once(PRELUDE_ENDS)
        .map(|(prelude, _)| format!("{prelude}{PRELUDE_ENDS}"))
        .expect("the prelude's words");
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
        std::fs::write(proc.join("cpuinfo"), "flags\t\t: fpu hypervisor\n").expect("its flags");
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
                     per_second=100; proc_root={}; machine_kind; {{ read -r -t 1 _ <> <(:); kill \
                     -TERM $$; }} & {asked}; echo ended",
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
            .output()
            .expect("bash runs");
        assert_eq!(ran.status.code(), Some(124), "{partition}: {ran:?}");
        assert_eq!(String::from_utf8_lossy(&ran.stdout), said, "{partition}");
    }
}

/// What the prelude `prelude`'s `spawns` said, given two seconds, over a
/// start stood in for by a `systemd-run` that sleeps `takes` seconds and
/// then ends with `ends` (or ends at once with it, where it is not 0), and
/// how long it took, on a stand-in of `/proc/cpuinfo` (`kind`, its
/// processor's flags), `/proc/uptime` and `/proc/stat`: at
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
    std::fs::write(proc.join("cpuinfo"), kind).expect("its processor's flags");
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
                 stuck; }}; per_second=100; proc_root={}; started_within=2; machine_kind; if \
                 spawns; then echo held; else echo failed; fi",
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
        .output()
        .expect("bash runs");
    assert!(ran.status.success(), "{ran:?}");
    (
        String::from_utf8_lossy(&ran.stdout).into_owned(),
        began.elapsed(),
    )
}
