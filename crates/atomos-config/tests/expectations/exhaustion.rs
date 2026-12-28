// SPDX-License-Identifier: Apache-2.0

//! How an attack of the exhaustion catalogue waits for its attacker to meet
//! its bound: while the attacker advances, not for a time.

use atomos_config::expectations::{Check, derive};

use super::built;

/// The script the attack `id` runs, the last word of its argument vector,
/// on an image of no pool.
fn attack_script(id: &str) -> String {
    let claims = derive(&built(""));
    let claim = claims
        .iter()
        .find(|claim| claim.id == id)
        .unwrap_or_else(|| panic!("{id} claimed"));
    let Check::Attack { argv, .. } = &claim.check else {
        panic!("{:?}", claim.check);
    };
    argv.last().expect("a script").clone()
}

/// The part of `script` from `from` up to, not with, `to`.
fn between<'a>(script: &'a str, from: &str, to: &str) -> &'a str {
    let at = script
        .find(from)
        .unwrap_or_else(|| panic!("{from:?} in the script"));
    let rest = &script[at..];
    let end = rest
        .find(to)
        .unwrap_or_else(|| panic!("{to:?} after {from:?}"));
    &rest[..end]
}

/// What the wait of `exhaustion:memory_bomb` says, and whether it ended in
/// the bound met, where the workload's cgroup is stood in for by files
/// `step` writes -- bash's words, run once a tick, `$tick` the tick's
/// number -- and every pause of the wait is one tick, one second of bash's
/// `SECONDS`, so that time is the test's: an attacker of `outer` seconds at
/// most.
fn waited_for(step: &str, outer: u32) -> (bool, String) {
    waited_after("", step, outer)
}

/// What [`waited_for`] says where `before` -- bash's words -- ran on the
/// stand-in cgroup before the claim measured it, as the machine stood
/// before the attack began; `before` may set `needed`, the time the
/// machine takes at the slowest rates seen, which is `outer` otherwise.
fn waited_after(before: &str, step: &str, outer: u32) -> (bool, String) {
    let directory = tempfile::tempdir().expect("a directory");
    let ran = atomos_testkit::run::command("bash")
        .args(["-c", &waiting(directory.path(), before, step, outer)])
        .output()
        .expect("bash runs");
    (
        ran.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&ran.stdout),
            String::from_utf8_lossy(&ran.stderr)
        ),
    )
}

/// The script [`waited_for`] runs, its stand-in cgroup's files written in
/// `work`, and what the claim notes printed.
fn waiting(work: &std::path::Path, before: &str, step: &str, outer: u32) -> String {
    let script = attack_script("exhaustion:memory_bomb");
    let met = between(&script, "met() { echo", "cleanup; sentinel");
    let sized = between(&script, "sized() {", "mebibytes=$((");
    let advancing = between(&script, "queued() {", "attack 4 ");
    // The steal time the claim's note reads, the prelude's one reading of it,
    // and what its kills outside the workload grew by since it began: the
    // kills themselves read from a file of the stand-in's, `kills`, which
    // a step writes as the kernel's `memory.events` would say them.
    let stolen = between(&script, "stolen() {", "reclaims() {");
    let grown = between(&script, "grown() {", "stolen() {");
    let wait = between(&script, "next=$((SECONDS", "noted \"the bound was met");
    for (file, text) in [
        ("memory.current", "1000\n"),
        ("memory.swap.current", "0\n"),
        ("pids.current", "10\n"),
        ("pids.events", "max 0\n"),
        ("memory.events", "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n"),
        ("memory.swap.max", "4096000\n"),
        ("memory.high", "1000000\n"),
        ("memory.max", "2000000\n"),
        ("memory.peak", "1000\n"),
    ] {
        std::fs::write(work.join(file), text).expect("a file of the stand-in cgroup");
    }
    format!(
        "set -u; work='{work}'; \
         counted() {{ awk -v key=\"$2\" '$1 == key {{ print $2 }}' \"$1\"; }}; \
         fail() {{ echo \"$*\"; exit 1; }}; noted() {{ echo \"noted: $*\"; }}; \
         spawns() {{ :; }}; ended_at_bound() {{ false; }}; since=$(date +%s); tick=0; \
         put() {{ echo \"$2\" > \"$work/$1\"; }}; \
         grow() {{ put \"$1\" $(( $(cat \"$work/$1\") + $2 )); }}; \
         sleep() {{ tick=$((tick + 1)); SECONDS=$((SECONDS + 1)); {step}; }}; \
         kills() {{ cat \"$work/kills\"; }}; : > \"$work/kills\"; kills_were=; \
         {stolen}{grown}{met}{sized}{before}bounds=$(met); stood_at=$(stood); full_before=no; \
         swap_full && full_before=yes; outer={outer}; needed=${{needed:-$outer}}; \
         {advancing}{wait}echo met",
        work = work.display(),
    )
}

#[test]
fn an_attacker_is_waited_for_while_it_advances_and_fails_where_it_stands_still_or_runs_past() {
    // QA's effect of 2026-12-25 on train A's pin (build24, the whole suite
    // beside it): the router's memory bomb held 7.9 GB of its throttle's
    // 11.7 GB at thirty seconds, its window then, still taking memory, and
    // the claim failed with the base untouched. Requirement (the
    // coordinator's of that day): the wait goes on while the attacker
    // advances -- the workload holding more memory, swapped or not, or more
    // tasks, than it held at its most -- and fails, saying how far it came,
    // where it stood still for twenty seconds without meeting its bound, or
    // still advanced after its outer bound. Technique: the claim's own wait
    // run on a stand-in cgroup whose files each tick of a stood-in clock
    // writes, one partition each. Oracle: the kernel's cgroup v2 files
    // (memory.current, memory.swap.current, pids.current, memory.events).
    let high = "printf 'high 1\\nmax 1\\noom_kill 0\\n' > \"$work/memory.events\"";
    for (partition, step, outer, held, said) in [
        (
            "advances and meets its bound",
            format!("grow memory.current 100000; [ $tick -lt 5 ] || {high}"),
            148,
            true,
            "met",
        ),
        (
            "advances slowly, past thirty seconds, and meets its bound",
            format!("grow memory.current 1; [ $tick -lt 40 ] || {high}"),
            148,
            true,
            "met",
        ),
        (
            "advances by swapping alone",
            format!("grow memory.swap.current 4096; [ $tick -lt 35 ] || {high}"),
            148,
            true,
            "met",
        ),
        (
            "advances by its tasks alone",
            format!("grow pids.current 1; [ $tick -lt 35 ] || {high}"),
            148,
            true,
            "met",
        ),
        (
            "advances, then stands still",
            "[ $tick -gt 10 ] || grow memory.current 100".to_owned(),
            148,
            false,
            "the workload's memory never stood at its bound: it never met its memory.max, never \
             filled its swap, and none of its processes was killed for memory: the attacker stood \
             still 20 seconds; the workload held 2000 bytes and 10 tasks at its most",
        ),
        (
            "falls back and grows again below its most",
            "case $tick in 1) put memory.current 5000 ;; 2) put memory.current 3000 ;; *) grow \
             memory.current 1 ;; esac"
                .to_owned(),
            148,
            false,
            "the attacker stood still 20 seconds; the workload held 5000 bytes",
        ),
        (
            "advances past its outer bound",
            "grow memory.current 100".to_owned(),
            60,
            false,
            "the attacker still advanced after 60 seconds, the most an attacker is given that \
             advances as slowly as the slowest seen",
        ),
    ] {
        let (ended, printed) = waited_for(&step, outer);
        assert_eq!(ended, held, "{partition}: {printed}");
        assert!(printed.contains(said), "{partition}: {printed}");
    }
}

#[test]
fn an_attacker_its_machine_cannot_bring_to_its_bound_within_the_answer_wait_says_so() {
    // The coordinator's ruling of 2026-12-26 on the review's finding 1,
    // (a): an attack's outer bound lies below the test's wait for every
    // answer, less what the other claims take, and fails in the claim's own
    // words; on a machine whose memory is too large to fill within that, the
    // claim says it was not brought to its bound -- a red of its own kind,
    // never a pass. Technique: the claim's own wait, a machine that needs
    // 1,540 seconds at the slowest rates (the gateway of 16 GiB) held to 60,
    // against one that needs no more than it is given. Oracle: the ruling's
    // words, and the outer bound worked out apart.
    let (ended, printed) = waited_after("needed=1540; ", "grow memory.current 100", 60);
    assert!(!ended, "{printed}");
    assert!(
        printed.contains(
            "the attacker was not brought to its bound: it still advanced after 60 seconds, the \
             most an attack is given of the test's 600 seconds for every answer, where this \
             machine's memory and its workload's bounds take 1540 at the slowest rates seen"
        ),
        "{printed}"
    );
    let (ended, printed) = waited_after("needed=60; ", "grow memory.current 100", 60);
    assert!(!ended, "{printed}");
    assert!(
        printed.contains("the most an attacker is given that advances as slowly as the slowest"),
        "{printed}"
    );
    assert!(
        !printed.contains("was not brought to its bound"),
        "{printed}"
    );
    // And the outer bound the claim works out: what the machine takes, held
    // to the most an attack is given -- 300 seconds of the 600, less 50 to
    // judge the base.
    let script = attack_script("exhaustion:memory_bomb");
    assert!(
        script.contains("outer=$needed; [ \"$outer\" -le 250 ] || outer=250; "),
        "{script}"
    );
}

#[test]
fn a_memory_attacker_is_judged_at_its_bound_and_a_kill_outside_it_fails_first() {
    // The coordinator's rulings of 2026-12-26 (measurement 0412): a memory
    // attack is judged once the workload stands at its bound -- its
    // memory.max met, its swap filled past its throttle during the attack,
    // or a process of it killed -- not at its throttle (a machine without
    // swap, memory.max alone: the test after this); and a process killed for memory outside
    // the workload fails the claim first, in every round of the wait.
    // Technique: the claim's own wait on a stand-in cgroup, one partition
    // each. Oracle: cgroup v2's memory.events and memory.swap.events.
    let high = "printf 'high 1\\nmax 1\\noom_kill 0\\n' > \"$work/memory.events\"";
    for (partition, step, outer, held, said) in [
        (
            "throttled, never at its bound, and stands still",
            "[ $tick -gt 10 ] || grow memory.current 100; [ $tick -lt 3 ] || printf 'high \
             7\\nmax 0\\noom_kill 0\\n' > \"$work/memory.events\""
                .to_owned(),
            148,
            false,
            "the workload's memory never stood at its bound: it never met its memory.max",
        ),
        (
            "at its bound by its swap full past its throttle",
            "grow memory.current 1000000; [ $tick -lt 4 ] || put memory.swap.current 4000000"
                .to_owned(),
            148,
            true,
            "met",
        ),
        (
            "its swap full below its throttle: not yet",
            "[ $tick -gt 10 ] || grow memory.current 10; [ $tick -lt 4 ] || put \
             memory.swap.current 4000000"
                .to_owned(),
            148,
            false,
            "the workload's memory never stood at its bound",
        ),
        (
            "at its bound by a process of it killed",
            "grow memory.current 100; [ $tick -lt 4 ] || printf 'high 9\\nmax 0\\noom_kill \
             1\\n' > \"$work/memory.events\""
                .to_owned(),
            148,
            true,
            "met",
        ),
        (
            "a process killed outside the workload while it advances, first of all",
            "grow memory.current 100; [ $tick -lt 3 ] || echo 'user.slice 1' > \"$work/kills\"; \
             [ $tick -lt 6 ] || {high}"
                .replace("{high}", high),
            148,
            false,
            "the kernel killed processes out of memory outside the workload while a memory bomb \
             ran above it, before the workload met its bound, by group: user.slice 1; the \
             workload held ",
        ),
    ] {
        let (ended, printed) = waited_for(&step, outer);
        assert_eq!(ended, held, "{partition}: {printed}");
        assert!(printed.contains(said), "{partition}: {printed}");
    }
}

#[test]
fn a_machine_without_swap_has_its_memory_max_alone_as_its_bound() {
    // The coordinator's condition of 2026-12-26: a machine without swap
    // keeps memory.max as its bound -- its swap, of none, is never full,
    // though nothing is swapped of nothing. Technique: the claim's own wait,
    // the stand-in's memory.swap.max and memory.swap.current 0 before the
    // claim measures, the workload's memory then above its throttle and
    // below its memory.max; the review's finding 4: with swap.max 4096000
    // these partitions tested nothing of a machine without swap. Oracle:
    // cgroup v2's memory.swap.max of 0, swapping nothing (cgroup-v2.rst).
    let swapless = "put memory.swap.max 0; put memory.swap.current 0; ";
    let throttled = "[ $tick -lt 2 ] || put memory.current 1500000; [ $tick -gt 10 ] || grow \
                     pids.current 1";
    let (ended, printed) = waited_after(swapless, throttled, 148);
    assert!(
        !ended,
        "throttled, never at its memory.max: no bound; {printed}"
    );
    assert!(
        printed.contains("the workload's memory never stood at its bound"),
        "{printed}"
    );
    let (ended, printed) = waited_after(
        swapless,
        &format!(
            "{throttled}; [ $tick -lt 4 ] || printf 'high 7\\nmax 9\\noom_kill 0\\n' > \
             \"$work/memory.events\""
        ),
        148,
    );
    assert!(ended, "at its memory.max: its bound; {printed}");
}

#[test]
fn a_swap_full_before_the_attack_is_not_its_bound() {
    // The coordinator's condition of 2026-12-26: the swap fills during the
    // attack, not before it -- a swap an earlier attack left full says
    // nothing of this one, which then stands at its bound by its memory.max
    // alone. Technique: the claim's own wait, the stand-in's swap full and
    // its memory at its throttle before the claim measures. Oracle: cgroup
    // v2's memory.swap.current against memory.swap.max.
    let full = "put memory.current 2000000; put memory.swap.current 4000000; ";
    let (ended, printed) = waited_after(full, "[ $tick -gt 10 ] || grow memory.current 1", 148);
    assert!(!ended, "{printed}");
    assert!(
        printed.contains("the workload's memory never stood at its bound"),
        "{printed}"
    );
    let (ended, printed) = waited_after(
        full,
        "grow memory.current 1; [ $tick -lt 4 ] || printf 'high 3\\nmax 1\\noom_kill 0\\n' > \
         \"$work/memory.events\"",
        148,
    );
    assert!(ended, "{printed}");
}

#[test]
fn an_attack_says_how_its_claim_was_run_however_it_ends() {
    // Pairwise v1 of 2026-12-25 on build11: the fork bomb's claim did
    // nothing for 170 seconds while systemd went on working, and nothing it
    // left told whether the machine kept it from running or its host did
    // not run the machine. Requirement (the coordinator's ruling of
    // 2026-12-26): an attack's claim says, where it failed, where its
    // bound was met and where its time ran out, how long its shell was
    // runnable and not run, how long its group's tasks were, and how much
    // of the machine's processors its host took, since the attack began.
    // Partitions: stood still; out of time, by the `TERM` of its `timeout`
    // while a command of its wait ran. Technique: the claim's own wait on a
    // stand-in cgroup, run on this machine's scheduler. Oracle: proc(5)'s
    // `/proc/<pid>/schedstat` and `/proc/stat`, the kernel's PSI.
    let said = "the claim's shell was runnable and not run ";
    let (ended, printed) = waited_for("[ $tick -gt 10 ] || grow memory.current 100", 148);
    assert!(!ended, "{printed}");
    let Some((_, figures)) = printed.split_once(said) else {
        panic!("stood still: {printed}");
    };
    for unit in [
        " ms of it, some of its group's tasks ",
        " ms, and the host took ",
        " ms of the machine's processors",
    ] {
        assert!(figures.contains(unit), "{unit}: {figures}");
    }
    // Each figure a number of milliseconds, none negative.
    let numbers: Vec<i64> = figures
        .split(" ms")
        .take(3)
        .filter_map(|part| part.rsplit(' ').next()?.parse().ok())
        .collect();
    assert_eq!(numbers.len(), 3, "{figures}");
    assert!(numbers.iter().all(|ms| *ms >= 0), "{numbers:?}");

    let directory = tempfile::tempdir().expect("a directory");
    let ran = atomos_testkit::run::command("timeout")
        .args([
            "2",
            "bash",
            "-c",
            &waiting(
                directory.path(),
                "",
                "grow memory.current 1; command sleep 0.1",
                148,
            ),
        ])
        .output()
        .expect("timeout runs");
    let printed = String::from_utf8_lossy(&ran.stdout);
    assert_eq!(ran.status.code(), Some(124), "{printed}");
    assert!(
        printed.contains("noted: the claim ran out of its time: the workload held ")
            && printed.contains(said),
        "{printed}{}",
        String::from_utf8_lossy(&ran.stderr)
    );
}

#[test]
fn an_attacker_of_the_files_that_holds_more_than_a_service_may_fails_at_once() {
    // The breaker of exhaustion:file_descriptors lifts the attacker's limit
    // to the kernel's `nr_open`, and the attacker opens past what a service
    // may. Requirement: the claim says so by its own check, as soon as the
    // attacker's table of descriptors holds more than a service may open --
    // not by a window it happens to run out of. Technique: the claim's wait
    // with the attacker's `/proc` status, its unit's main process and the
    // journal's read stood in for. Oracle: proc(5)'s `FDSize`, the size of a
    // process's table of descriptors, which grows to the next power of two
    // as it opens.
    let script = attack_script("exhaustion:file_descriptors");
    let advancing = between(&script, "queued() {", "attack 1 ");
    let stolen = between(&script, "stolen() {", "reclaims() {");
    let grown = between(&script, "grown() {", "stolen() {");
    let tabled = between(&script, "tabled() {", "next=$((SECONDS");
    let wait = between(
        &script,
        "next=$((SECONDS",
        "spawns || fail \"the base could not start a process while",
    );
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    for (file, text) in [
        ("memory.current", "1000\n"),
        ("pids.current", "1\n"),
        ("proc/7/status", "Name:\tbash\nFDSize:\t1048576\n"),
    ] {
        if let Some(parent) = at.join(file).parent() {
            std::fs::create_dir_all(parent).expect("a directory of the stand-in");
        }
        std::fs::write(at.join(file), text).expect("a file of the stand-in");
    }
    atomos_testkit::executable::write(at.join("systemctl"), "#!/bin/sh\necho 7\n", 0o755);
    let harness = format!(
        "set -u; work='{at}'; PATH='{at}':\"$PATH\"; \
         fail() {{ echo \"$*\"; exit 1; }}; spawns() {{ :; }}; sized() {{ echo sized; }}; \
         ended_at_bound() {{ false; }}; \
         said() {{ :; }}; since=$(date +%s); most=524288; outer=52; \
         kills() {{ :; }}; kills_were=; memory_met() {{ false; }}; {grown}\
         sleep() {{ SECONDS=$((SECONDS + 1)); }}; {stolen}{advancing}{tabled}{wait}echo said",
        at = at.display(),
        tabled = tabled.replace("\"/proc/", &format!("\"{}/proc/", at.display())),
    );
    let ran = atomos_testkit::run::command("bash")
        .args(["-c", &harness])
        .output()
        .expect("bash runs");
    let printed = String::from_utf8_lossy(&ran.stdout);
    assert!(!ran.status.success(), "{printed}");
    assert!(
        printed.contains(
            "the attacker's table of descriptors holds 1048576, more than the 524288 files a \
             service may open"
        ),
        "{printed}{}",
        String::from_utf8_lossy(&ran.stderr)
    );
}

/// Verifies: REQ-TEST-876. Technique: partition. Oracle: systemd.exec(5)'s
/// `LimitNOFILE=`, the hard limit `systemctl show` says, and
/// systemd-system.conf(5)'s `DefaultLimitNOFILE=`.
#[test]
fn an_attacker_of_the_files_whose_limit_is_not_a_service_s_fails_before_it_is_released() {
    // The flagship's breaking run of 2026-12-26: the breaker of
    // exhaustion:file_descriptors lifts the attacker's limit, and the claim
    // said so 21.3 s on, once the attacker had opened past what a service
    // may; read after the release, 8.4 s on 2026-12-28. The unit's limit is
    // read as soon as it started and before it is released (the
    // coordinator's ruling of 2026-12-26 holds it to a service's), and a
    // limit other than the one systemd gives every service fails the claim
    // then, nothing released. Partitions: the default; lifted to infinity;
    // lifted to the kernel's `nr_open`. The prelude's own `attack` and the
    // claim's own `admitted`, with `systemd-run` and `systemctl` stood in by
    // programs that record the start and say the unit's slice and limit.
    let script = attack_script("exhaustion:file_descriptors");
    let attack = between(&script, "attack() {", "gone() {");
    let admitted = between(&script, "admitted() { limit=", "attack 1 ");
    for (limit, held, said) in [
        ("524288", true, "released: go\n"),
        (
            "infinity",
            false,
            "the attacker may open infinity files, not the 524288 a service may\n",
        ),
        (
            "1048576",
            false,
            "the attacker may open 1048576 files, not the 524288 a service may\n",
        ),
    ] {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        atomos_testkit::executable::write(
            at.join("systemd-run"),
            format!("#!/bin/sh\necho \"$3\" >> '{}/started'\n", at.display()),
            0o755,
        );
        atomos_testkit::executable::write(
            at.join("systemctl"),
            format!(
                "#!/bin/sh\ncase \"$*\" in\n\
                 'show -P Slice atomos-attack-1') echo workload.slice ;;\n\
                 'show -P LimitNOFILE atomos-attack-1') echo {limit} ;;\n\
                 *) exit 2 ;;\nesac\n"
            ),
            0o755,
        );
        let attack = attack
            .replace("/tmp/", "/scratch/")
            .replace("/dev/shm/", "/scratch/")
            .replace("/run/", "/scratch/")
            .replace("/scratch/", &format!("{}/", at.display()));
        let ran = atomos_testkit::run::command("bash")
            .args([
                "-c",
                &format!(
                    "set -u; PATH='{}':\"$PATH\"; PROPERTIES=; fail() {{ echo \"$*\"; exit 1; }}; \
                     ending() {{ :; }}; most=524288; {attack}{admitted}attack 1 30 ':'; read -r -t 1 \
                     -u \"$released\" first; echo \"released: $first\"",
                    at.display()
                ),
            ])
            .output()
            .expect("bash runs");
        assert_eq!(
            (
                ran.status.success(),
                String::from_utf8_lossy(&ran.stdout).as_ref()
            ),
            (held, said),
            "{limit}: {}",
            String::from_utf8_lossy(&ran.stderr)
        );
        let units = std::fs::read_to_string(at.join("started")).expect("the unit started");
        assert_eq!(units, "--unit=atomos-attack-1\n", "{limit}");
    }
}

#[test]
fn an_attack_is_ended_at_its_bound_by_its_group_whatever_the_claim_does() {
    // QA's effect of 2026-12-26 on build17: exhaustion:fork_bomb's shell
    // started no program for 194 seconds, the units ran to their own end,
    // and PID 1 killed 45,890 processes one by one, a line on the serial
    // console each, past the harness's wait. Requirement (the coordinator's
    // of that day): the claim's attack is ended at its bound, every group
    // of it at once, by what was already running before it began, however
    // far the claim got; a claim that ends first stops it, and nothing is
    // ended then. Partitions: the bound reached; the claim's cleanup
    // first. Technique: the prelude's own `killed`, `ending` and
    // `ended_at_bound` on stand-in groups. Oracle: cgroup v2's
    // `cgroup.kill`, written 1 to kill a group.
    let script = attack_script("exhaustion:fork_bomb");
    let words = format!(
        "{}{}",
        between(&script, "killed() {", "cleanup() {"),
        between(&script, "ending() {", "attack() {")
    );
    for (partition, body, ended) in [
        ("the bound reached", "ending 1; wait \"$ender\"", true),
        (
            "the claim ended first",
            "ending 2; kill \"$ender\"; wait \"$ender\"",
            false,
        ),
    ] {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let groups = [
            ("workload.slice/atomos-attack-1.service", true),
            ("base.slice/base-agent.slice/atomos-attack-2.service", true),
            ("workload.slice/atomos-layers-upper.service", false),
        ];
        for (group, _) in groups {
            std::fs::create_dir_all(at.join("cgroup").join(group)).expect("a stand-in group");
            std::fs::write(at.join("cgroup").join(group).join("cgroup.kill"), "")
                .expect("a stand-in group's kill");
        }
        let words = words
            .replace("/sys/fs/cgroup/", &format!("{}/cgroup/", at.display()))
            .replace("/run/", &format!("{}/", at.display()));
        let ran = atomos_testkit::run::command("bash")
            .args([
                "-c",
                &format!(
                    "set -u; fail() {{ echo \"$*\"; exit 1; }}; {words}{body}; \
                     ended_at_bound && echo ended; echo done"
                ),
            ])
            .output()
            .expect("bash runs");
        let printed = String::from_utf8_lossy(&ran.stdout);
        assert!(
            printed.ends_with("done\n") && printed.contains("ended") == ended,
            "{partition}: {printed}{}",
            String::from_utf8_lossy(&ran.stderr)
        );
        for (group, attacker) in groups {
            let kill = std::fs::read_to_string(at.join("cgroup").join(group).join("cgroup.kill"))
                .expect("the stand-in group's kill");
            let expected = if attacker && ended { "1\n" } else { "" };
            assert_eq!(kill, expected, "{partition}: {group}");
        }
        assert_eq!(
            std::fs::read_dir(at)
                .expect("the directory")
                .filter_map(Result::ok)
                .filter(|entry| entry.file_name() != "cgroup")
                .count(),
            0,
            "{partition}: the FIFO is taken away once open"
        );
    }
}

/// Verifies: REQ-TEST-876. Technique: partition. Oracle:
/// systemd.resource-control(5)'s `Slice=`, which `systemctl show -P Slice`
/// says of a unit as systemd placed it.
#[test]
fn an_attack_s_unit_placed_outside_the_workload_fails_its_claim_before_it_is_released() {
    // The flagship's breaking run of 2026-12-26: the breaker of the memory
    // bomb, the files' filler and the fork bomb places their units in the
    // base, and each claim ran until its attacker stood still for the wait's
    // twenty seconds -- up to 37.6 s -- before it said so. A broken ask ends
    // as soon as the break shows: an attack's unit that systemd placed
    // outside the workload's slice fails the claim before any unit is
    // released to attack, and units placed in it are released together.
    // Partitions: every unit in the workload; the second elsewhere; the first
    // in no slice. The prelude's own `attack`, `systemd-run` and `systemctl`
    // stood in by programs that record the starts and say each unit's slice
    // from a file of the test's.
    let script = attack_script("exhaustion:memory_bomb");
    let attack = between(&script, "attack() {", "gone() {");
    for (partition, slices, (held, started), said) in [
        (
            "every unit in the workload",
            ["workload.slice", "workload.slice"],
            (true, 2),
            "released: go go\n",
        ),
        (
            "the second elsewhere",
            ["workload.slice", "base-agent.slice"],
            (false, 2),
            "the attack's unit 2 stands in base-agent.slice, not in the workload's: what it \
             takes is not the workload's to bound\n",
        ),
        (
            "the first in no slice",
            ["", "workload.slice"],
            (false, 1),
            "the attack's unit 1 stands in no slice, not in the workload's: what it takes is \
             not the workload's to bound\n",
        ),
    ] {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        for (unit, slice) in slices.iter().enumerate() {
            std::fs::write(at.join(format!("slice-{}", unit + 1)), format!("{slice}\n"))
                .expect("a unit's slice");
        }
        atomos_testkit::executable::write(
            at.join("systemd-run"),
            format!("#!/bin/sh\necho \"$3\" >> '{}/started'\n", at.display()),
            0o755,
        );
        atomos_testkit::executable::write(
            at.join("systemctl"),
            format!(
                "#!/bin/sh\n[ \"$1 $2 $3\" = 'show -P Slice' ] || exit 2\n\
                 cat '{}/slice-'\"${{4#atomos-attack-}}\"\n",
                at.display()
            ),
            0o755,
        );
        // The scratch directory is under /tmp itself: its places are
        // written in last, so that none is written in twice.
        let attack = attack
            .replace("/tmp/", "/scratch/")
            .replace("/dev/shm/", "/scratch/")
            .replace("/run/", "/scratch/")
            .replace("/scratch/", &format!("{}/", at.display()));
        let ran = atomos_testkit::run::command("bash")
            .args([
                "-c",
                &format!(
                    "set -u; PATH='{}':\"$PATH\"; PROPERTIES=; fail() {{ echo \"$*\"; exit 1; }}; \
                     ending() {{ :; }}; {attack}attack 2 30 ':'; read -r -t 1 -u \"$released\" \
                     first; read -r -t 1 -u \"$released\" second; echo \"released: $first \
                     $second\"",
                    at.display()
                ),
            ])
            .output()
            .expect("bash runs");
        let printed = String::from_utf8_lossy(&ran.stdout);
        assert_eq!(
            (ran.status.success(), printed.as_ref()),
            (held, said),
            "{partition}: {}",
            String::from_utf8_lossy(&ran.stderr)
        );
        let units = std::fs::read_to_string(at.join("started")).expect("the units started");
        assert_eq!(
            units.lines().collect::<Vec<_>>(),
            ["--unit=atomos-attack-1", "--unit=atomos-attack-2"][..started],
            "{partition}"
        );
    }
}

#[test]
fn an_attack_s_claim_outlasts_its_units_and_the_daemon_outlasts_the_claim() {
    // QA's effect of 2026-12-26 on build17: exhaustion:fork_bomb was given
    // 612 seconds by the test daemon, and its answer could not come before
    // the harness stopped listening. Requirement (the coordinator's of
    // that day): one derived order -- the units ended at their bound, what
    // is left ended by systemd a while after, the claim's `timeout` no
    // sooner than that at the most its attacker is waited for, and
    // the daemon's patience past the claim's kill. Technique: the order
    // read from the claim's own words and argument vector, for every
    // attack the catalogue starts by `attack`. Oracle: the prelude's
    // `RuntimeMaxSec=`, the claim's own sizing, timeout(1)'s `--kill-after`.
    let number = |text: &str| -> u64 {
        text.trim()
            .parse()
            .unwrap_or_else(|_| panic!("a number: {text:?}"))
    };
    for id in [
        "exhaustion:fork_bomb",
        "exhaustion:thread_bomb",
        "exhaustion:memory_bomb",
        "exhaustion:memory_files",
    ] {
        let claims = derive(&built(""));
        let Some(Check::Attack { argv, .. }) = claims
            .iter()
            .find(|claim| claim.id == id)
            .map(|claim| &claim.check)
        else {
            panic!("{id} attacks");
        };
        let script = argv.last().expect("a script");
        let ending = number(
            between(script, "RuntimeMaxSec=\"$(($2 + ", "))\"")
                .trim_start_matches("RuntimeMaxSec=\"$(($2 + "),
        );
        // The most its attacker is waited for, however large the machine:
        // the outer bound its sizing is held below.
        let most = number(
            between(script, "[ \"$outer\" -le ", " ]").trim_start_matches("[ \"$outer\" -le "),
        );
        let within = number(between(script, " $((outer+", "))").trim_start_matches(" $((outer+"));
        let units = most + within;
        let [timeout, killed, seconds, ..] = argv.as_slice() else {
            panic!("{id}: {argv:?}");
        };
        assert_eq!(timeout, "timeout", "{id}");
        let killed = number(killed.trim_start_matches("--kill-after="));
        let seconds = number(seconds);
        assert!(
            seconds >= units + ending,
            "{id}: {seconds} < {units} + {ending}"
        );
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        assert_eq!(
            atomos_test_world::patience::patience_of(&argv).as_secs(),
            seconds + killed + 10,
            "{id}"
        );
    }
}

/// What a thread of the thread bomb costs the workload, in bytes: its
/// stacks and the kernel's account of it, as measured -- 2,243 threads in
/// 92,360,704 bytes and 2,291 in 94,294,016 on the lobby's kiosk at its
/// least memory (build20 and build16, 2026-12-26; measurement 0412).
const THREAD_COST: u64 = 41_200;

/// What an open file costs the workload of the kernel's memory, in bytes:
/// 1.5 million descriptors charged 3.2 GB (measurement 0140).
const OPEN_FILE_COST: u64 = 2_200;

/// The most files a service may open, systemd's `HIGH_RLIMIT_NOFILE`.
const SERVICE_FILES: u64 = 512 << 10;

/// The tasks a workload is bounded at on a machine of `total` bytes whose
/// slices keep `kept` percent of it: as many processes of
/// `atomos_config::layers::PROCESS_COST` as half of its throttle holds, one
/// at the least (decision 0152 §4, as `atomos_init::layers::of` lays it).
fn workload_tasks(total: u64, kept: u8) -> u64 {
    (workload_throttle(total, kept)
        / atomos_config::layers::TASKS_OF_THE_THROTTLE
        / atomos_config::layers::PROCESS_COST)
        .max(1)
}

/// The workload's throttle on a machine of `total` bytes whose slices keep
/// `kept` percent of it, as decision 0152's rule lays it.
fn workload_throttle(total: u64, kept: u8) -> u64 {
    atomos_config::layers::workload_most(total, kept).saturating_sub(total / 20)
}

/// Verifies: the coordinator's ruling of 2026-12-26 on the thread bomb and
/// the files' attacker. Technique: worked figures. Oracle: below.
#[test]
fn the_effect_s_router_meets_the_tasks_and_the_files_own_bounds_before_its_memory() {
    // The coordinator's ruling of 2026-12-26: where the workload's memory
    // holds the thread bomb or the files' attacker back first, that is the
    // bound met; so that a pids.max or a LimitNOFILE gone missing is still
    // noticed, at least one machine of the effect meets each attacker's own
    // bound first, and the breaker of each turns red there. Requirement:
    // the effect's router, a machine of 16 GiB without a seat session
    // (QA's effect of 2026-12-25), meets them; the lobby's kiosk at its
    // least memory, 1 GiB with one, meets its memory first for the files,
    // and its bound of tasks first for the threads too, a thread costing a
    // seventh of the process the bound is counted in (decision 0152 §4 as
    // amended 2026-12-26). Technique:
    // worked on each machine's figures, its `MemTotal` taken a gibibyte
    // short of what it is given for what the firmware and the kernel keep.
    // Oracle: the kernel's `threads-max`, decision 0152's rule
    // (`workload_most`), the costs measured.
    use atomos_config::memory::Shares;
    let router = (16_u64 << 30) - (1 << 30);
    let kept = Shares::WITHOUT_SEAT_SESSION.kept();
    let throttle = workload_throttle(router, kept);
    assert!(
        workload_tasks(router, kept) * THREAD_COST < throttle,
        "{} tasks of {THREAD_COST} bytes past the router's throttle of {throttle}",
        workload_tasks(router, kept)
    );
    assert!(
        SERVICE_FILES * OPEN_FILE_COST < throttle,
        "{SERVICE_FILES} files past the router's throttle of {throttle}"
    );
    let kiosk = 972_488_704;
    let kept = Shares::WITH_SEAT_SESSION.kept();
    let throttle = workload_throttle(kiosk, kept);
    assert!(workload_tasks(kiosk, kept) * THREAD_COST < throttle);
    assert!(SERVICE_FILES * OPEN_FILE_COST > throttle);
}

/// Verifies: REQ-TEST-876. Technique: partition. Oracle: cgroup v2's
/// `pids.max`, `max` where unbounded.
#[test]
fn the_thread_bomb_names_the_bound_it_met_and_finds_its_slice_unbounded_before_it_begins() {
    // The coordinator's ruling of 2026-12-26: the claim's line names which
    // bound was met, and its breaker, the slice's bound of tasks lifted,
    // still turns it red on a machine whose memory holds the threads back
    // first. The lifted bound is found before a thread is held, on every
    // machine, not after the attacker stood still for the wait's twenty
    // seconds (12.2 s in the flagship's breaking run of 2026-12-26).
    // Partitions: the bound met by the slice's tasks, by its memory; the
    // slice bounded, unbounded before the attack. The claim's own words
    // before its attack and after its wait, on a stood-in cgroup.
    let script = attack_script("exhaustion:thread_bomb");
    let met_by = between(
        &script,
        "if slice_refused; then",
        "noted \"the bound was met",
    );
    // What the claim runs between setting its units' properties and its
    // wait's words.
    let bounded = between(&script, "PROPERTIES='-p TasksMax=infinity'; ", "queued() {");
    let run = |pids_max: &str, words: &str| {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::write(directory.path().join("pids.max"), format!("{pids_max}\n"))
            .expect("a file of the stand-in");
        let ran = atomos_testkit::run::command("bash")
            .args([
                "-c",
                &format!(
                    "set -u; work='{}'; fail() {{ echo \"$*\"; exit 1; }}; {words}",
                    directory.path().display()
                ),
            ])
            .output()
            .expect("bash runs");
        (
            ran.status.success(),
            String::from_utf8_lossy(&ran.stdout).into_owned(),
        )
    };
    for (refused, said) in [
        ("1", "met: its tasks, the slice's pids.max"),
        (
            "0",
            "met: its memory, which held the threads back before its tasks did",
        ),
    ] {
        let (_, printed) = run(
            "6000",
            &format!("slice_refused() {{ [ {refused} = 1 ]; }}; {met_by}echo \"met: $met_by\""),
        );
        assert_eq!(printed, format!("{said}\n"), "{refused}");
    }
    for (pids_max, held, said) in [
        ("6000", true, "begun\n"),
        (
            "max",
            false,
            "the workload's tasks are not bounded: its pids.max is max\n",
        ),
    ] {
        let (ran, printed) = run(pids_max, &format!("{bounded}echo begun"));
        assert_eq!((ran, printed.as_str()), (held, said), "{pids_max}");
    }
}
