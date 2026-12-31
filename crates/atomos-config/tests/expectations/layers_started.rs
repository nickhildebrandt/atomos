// SPDX-License-Identifier: Apache-2.0

//! The base's start judged by the time its machine ran, never by the time
//! a host that did not run it took away (REQ-BOOT-244): the prelude's
//! `spawns` over a stand-in of the kernel's accounting, and a claim out of
//! its time reading what its unended start waits on.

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
        atomos_testkit_programs::executable::write(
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
    atomos_testkit_programs::executable::write(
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
