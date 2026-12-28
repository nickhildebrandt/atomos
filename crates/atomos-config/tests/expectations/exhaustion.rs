// SPDX-License-Identifier: Apache-2.0

//! How an attack of the exhaustion catalogue waits for its attacker to meet
//! its bound: while the attacker advances, not for a time. And the grant of
//! realtime scheduling beside the catalogue's fork bomb: answering within
//! its canary's bound, the same run throughout.

use atomos_config::expectations::{Breaker, Check, GRANT_ANSWERS_WITHIN_MS, Level, derive};
use atomos_test_world::answer::Taken;

use super::built;

/// Ada at a desktop: a machine that runs the grant of realtime scheduling.
const A_DESKTOP: &str = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
                         desktop:\n  users: [ada]\n";

/// The claim of the grant beside the fork bomb.
const BESIDE_THE_BOMB: &str = "exhaustion:realtime_grant_beside_fork_bomb";

/// The script the attack `id` runs, the last word of its argument vector,
/// on an image of no pool.
fn attack_script(id: &str) -> String {
    attack_script_of("", id)
}

/// The script the attack `id` runs on the machine `source` builds.
fn attack_script_of(source: &str, id: &str) -> String {
    let claims = derive(&built(source));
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
    // What the claim's kills outside the workload grew by since it began:
    // the kills themselves read from a file of the stand-in's, `kills`,
    // which a step writes as the kernel's `memory.events` would say them.
    let grown = between(&script, "grown() {", "reclaims() {");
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
         run_time() {{ run_at=\"$((SECONDS * 1000)) ${{STOOD:-0}}\"; }}; \
         ran_since() {{ local was; read -r -a was <<< \"$1\"; stood_ms=$(( ${{STOOD:-0}} - \
         was[1] )); taken_ms=$stood_ms; waited_ms=$(( SECONDS * 1000 - was[0] )); \
         ran_ms=$(( waited_ms - taken_ms )); host_took=\"{host_took}\"; }}; \
         put() {{ echo \"$2\" > \"$work/$1\"; }}; \
         grow() {{ put \"$1\" $(( $(cat \"$work/$1\") + $2 )); }}; \
         sleep() {{ tick=$((tick + 1)); SECONDS=$((SECONDS + 1)); {step}; }}; \
         kills() {{ cat \"$work/kills\"; }}; : > \"$work/kills\"; kills_were=; \
         {grown}{met}{sized}{before}bounds=$(met); stood_at=$(stood); full_before=no; \
         swap_full && full_before=yes; outer={outer}; needed=${{needed:-$outer}}; \
         {advancing}{wait}echo met",
        work = work.display(),
        host_took = Taken::said_of("0", "$stood_ms"),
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
             still 20 seconds of the time the machine ran; the workload held 2000 bytes and 10 \
             tasks at its most",
        ),
        (
            "falls back and grows again below its most",
            "case $tick in 1) put memory.current 5000 ;; 2) put memory.current 3000 ;; *) grow \
             memory.current 1 ;; esac"
                .to_owned(),
            148,
            false,
            "the attacker stood still 20 seconds of the time the machine ran; the workload held \
             5000 bytes",
        ),
        (
            // REQ-BOOT-244: from the tenth second on, its host did not run
            // the machine, every second of it -- no stillness of the
            // attacker's own.
            "stands still while its machine is not run",
            format!(
                "[ $tick -gt 10 ] || grow memory.current 100; [ $tick -le 10 ] || STOOD=$(( (tick \
                 - 10) * 1000 )); [ $tick -lt 40 ] || {high}"
            ),
            148,
            true,
            "met",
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
        // REQ-BOOT-244: a stillness the clock alone would have failed, and
        // the time its host did not run the machine kept within twenty
        // seconds, is said once, with both lengths; no other is.
        let notes = printed.matches("noted: the attacker stood still ").count();
        if partition == "stands still while its machine is not run" {
            assert_eq!(notes, 1, "{partition}: {printed}");
            // The stand-in's clock is the shell's own, which a slow run
            // moves on: the note's lengths are judged by what they mean --
            // twenty seconds or more on the clock, fewer than twenty of
            // them run -- not by the second they fell on.
            // What the host took between them, in the test daemon's own
            // words.
            let (clock, taken) = printed
                .split_once("noted: the attacker stood still ")
                .and_then(|(_, rest)| rest.split_once(" ms on the clock; "))
                .and_then(|(clock, rest)| {
                    let (took, rest) =
                        rest.split_once("; of that, its 20 seconds do not count ")?;
                    let (taken, _) = rest.split_once(" ms\n")?;
                    (took == Taken::said_of("0", taken))
                        .then_some((clock.parse::<u64>().ok()?, taken.parse::<u64>().ok()?))
                })
                .unwrap_or_else(|| panic!("{partition}: one note of both lengths: {printed}"));
            assert!(
                clock >= 20_000 && taken <= clock && clock - taken < 20_000,
                "{partition}: {printed}"
            );
        } else {
            assert_eq!(notes, 0, "{partition}: {printed}");
        }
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
    // runnable and not run and how long its group's tasks were, since the
    // attack began; what its host took the test daemon says first in the
    // failed answer (roadmap M0.649). Partitions: stood still; out of time,
    // by the `TERM` of its `timeout` while a command of its wait ran.
    // Technique: the claim's own wait on a stand-in cgroup, run on this
    // machine's scheduler. Oracle: proc(5)'s `/proc/<pid>/schedstat`, the
    // kernel's PSI.
    let said = "the claim's shell was runnable and not run ";
    let (ended, printed) = waited_for("[ $tick -gt 10 ] || grow memory.current 100", 148);
    assert!(!ended, "{printed}");
    let Some((_, figures)) = printed.split_once(said) else {
        panic!("stood still: {printed}");
    };
    for unit in [" ms of it, and some of its group's tasks ", " ms"] {
        assert!(figures.contains(unit), "{unit}: {figures}");
    }
    // Each figure a number of milliseconds, none negative.
    let numbers: Vec<i64> = figures
        .split(" ms")
        .take(2)
        .filter_map(|part| part.rsplit(' ').next()?.parse().ok())
        .collect();
    assert_eq!(numbers.len(), 2, "{figures}");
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
    let grown = between(&script, "grown() {", "reclaims() {");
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
         run_time() {{ run_at=$((SECONDS * 1000)); }}; ran_since() {{ stood_ms=0; taken_ms=0; \
         waited_ms=$(( SECONDS * 1000 - $1 )); ran_ms=$waited_ms; }}; \
         ended_at_bound() {{ false; }}; \
         said() {{ :; }}; since=$(date +%s); most=524288; outer=52; \
         kills() {{ :; }}; kills_were=; memory_met() {{ false; }}; {grown}\
         sleep() {{ SECONDS=$((SECONDS + 1)); }}; {advancing}{tabled}{wait}echo said",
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

/// Verifies: REQ-TEST-918. Technique: partition. Oracle: systemd.exec(5)'s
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

/// Verifies: REQ-TEST-918. Technique: partition. Oracle:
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
    for (id, source) in [
        ("exhaustion:fork_bomb", ""),
        ("exhaustion:thread_bomb", ""),
        ("exhaustion:memory_bomb", ""),
        ("exhaustion:memory_files", ""),
        (BESIDE_THE_BOMB, A_DESKTOP),
    ] {
        let claims = derive(&built(source));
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
        let [timeout, killed, seconds, ..] = &argv[..] else {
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
    // (`atomos_layer_memory::of`, the workload's throttle and tasks), the
    // costs measured -- on machines whose own hold less than their floor,
    // their room and what their slices keep (at 1 GiB with a seat, 565 MB
    // against 746 MB), as a machine that holds nothing of its own beyond
    // those.
    use atomos_config::memory::Shares;
    let router = atomos_layer_memory::of(
        (16_u64 << 30) - (1 << 30),
        Shares::WITHOUT_SEAT_SESSION.kept(),
        0,
    );
    assert!(
        router.tasks * THREAD_COST < router.high,
        "{} tasks of {THREAD_COST} bytes past the router's throttle of {}",
        router.tasks,
        router.high
    );
    assert!(
        SERVICE_FILES * OPEN_FILE_COST < router.high,
        "{SERVICE_FILES} files past the router's throttle of {}",
        router.high
    );
    let kiosk = atomos_layer_memory::of(972_488_704, Shares::WITH_SEAT_SESSION.kept(), 0);
    assert!(kiosk.tasks * THREAD_COST < kiosk.high);
    assert!(SERVICE_FILES * OPEN_FILE_COST > kiosk.high);
}

/// Verifies: REQ-TEST-918. Technique: partition. Oracle: cgroup v2's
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

#[test]
fn the_grant_beside_a_fork_bomb_is_claimed_where_the_machine_runs_it_and_broken_in_the_workload() {
    // Decision 0152 §2 and 0253 §7, measurement 0424: the grant of realtime
    // scheduling stands in the base, so that a flood of the workload keeps
    // it from nothing. Requirement: a machine that runs the grant -- one
    // with a desktop session -- is asked so in the attack round, by the
    // catalogue's fork bomb, and the claim is broken by the grant placed in
    // the workload again, started there, and mended by its drop-in taken
    // away and the grant started again. Partitions: a desktop session; none.
    // Oracle: decision 0152's slices, systemd.resource-control(5)'s
    // `Slice=`.
    let claims = derive(&built(A_DESKTOP));
    let claim = claims
        .iter()
        .find(|claim| claim.id == BESIDE_THE_BOMB)
        .unwrap_or_else(|| panic!("{BESIDE_THE_BOMB} claimed"));
    assert_eq!(claim.level, Level::Three);
    assert_eq!(claim.origin.field(), "desktop");
    let Check::Attack { argv, .. } = &claim.check else {
        panic!("an attack: {:?}", claim.check);
    };
    let script = argv.last().expect("a script");
    // The catalogue's own bomb, judged as the base is judged.
    assert!(
        script.contains(
            "attack 4 $((outer+87)) 'exec 2>/dev/null; bomb() { bomb | bomb & }; bomb; while :; \
             do wait; done'; "
        ),
        "{script}"
    );
    assert!(script.contains(
        "spawns || fail \"the base could not start a process while a fork \
             bomb ran above it\""
    ));
    let Breaker::Commands { breaks, mends, .. } = &claim.breaker else {
        panic!("broken by commands: {:?}", claim.breaker);
    };
    assert!(
        breaks.starts_with("mkdir -p '/run/systemd/system/atomos-realtime.service.d' && ")
            && breaks.contains("[Service]\nSlice=workload.slice\nCPUWeight=100\n")
            && breaks.ends_with(" && systemctl restart atomos-realtime.service"),
        "{breaks}"
    );
    assert!(
        mends.starts_with("rm '/run/systemd/system/atomos-realtime.service.d/")
            && mends.ends_with(" && systemctl restart atomos-realtime.service"),
        "{mends}"
    );
    // A machine without a desktop session runs no grant to ask.
    let bare: Vec<String> = derive(&built(""))
        .into_iter()
        .map(|claim| claim.id)
        .filter(|id| id == BESIDE_THE_BOMB)
        .collect();
    assert_eq!(bare, Vec::<String>::new());
}

/// One way the grant's part of [`BESIDE_THE_BOMB`] may find the machine: how each
/// call to the grant ends (bash's words, `$call` its number), the grant's run
/// as the attack begins and once its calls were answered, how each of the
/// bomb's units is asked whether it runs (bash's words, `$3` the unit), what
/// the grant's journal says, whether it is read whole, and the seconds the
/// calls are given together.
struct Found<'a> {
    group: &'a str,
    answers: &'a str,
    before: &'a str,
    after: &'a str,
    running: &'a str,
    journal: &'a str,
    read_whole: bool,
    calls_within: u32,
}

/// The machine as the claim holds it: every call answered, the same run, the
/// bomb running, nothing starved.
const ANSWERING: Found<'static> = Found {
    group: "0::/base.slice/base-agent.slice/atomos-realtime.service",
    answers: "exit 0",
    before: "run-1",
    after: "run-1",
    running: "exit 0",
    journal: "atomos-realtime: granted SCHED_RR at priority 20 to thread 643 of process 625, the \
              sound server of user 36398",
    read_whole: true,
    calls_within: 20,
};

/// What the grant's part of [`BESIDE_THE_BOMB`] says, and whether it held, where
/// `busctl`, `systemctl` and the test daemon's reader of the journal are
/// stood in for as `found` has it; and what the grant was asked.
fn the_grant_held(found: &Found<'_>) -> (bool, String, String) {
    let script = attack_script_of(A_DESKTOP, BESIDE_THE_BOMB);
    let ready = between(
        &script,
        "why=$({ timeout --foreground 6 busctl --system --timeout=5s",
        "attack 4 ",
    );
    let beside = between(&script, "grant_pid=$(", "stall=$(( $(stalled) - stall )); ");
    assert!(beside.contains("calls_end=$((SECONDS + 20)); "), "{beside}");
    let beside = beside.replace(
        "calls_end=$((SECONDS + 20)); ",
        &format!("calls_end=$((SECONDS + {})); ", found.calls_within),
    );
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    std::fs::write(
        at.join("runs"),
        format!("{}\n{}\n", found.before, found.after),
    )
    .expect("the runs");
    std::fs::write(at.join("journal"), format!("{}\n", found.journal)).expect("the journal");
    if !found.group.is_empty() {
        std::fs::create_dir_all(at.join("proc/639")).expect("the grant's process");
        std::fs::write(at.join("proc/639/cgroup"), format!("{}\n", found.group))
            .expect("the grant's group");
    }
    atomos_testkit::executable::write(
        at.join("busctl"),
        format!(
            "#!/bin/bash\necho \"$*\" >> '{at}/asked'\ncall=$(grep -c -- --timeout=750ms \
             '{at}/asked')\nif {answers}; then echo 'i 20'; else echo 'Call failed: Connection \
             timed out' >&2; exit 1; fi\n",
            at = at.display(),
            answers = found.answers,
        ),
        0o755,
    );
    atomos_testkit::executable::write(
        at.join("systemctl"),
        format!(
            "#!/bin/bash\ncase \"$*\" in\n'show -P InvocationID atomos-realtime.service') \
             head -1 '{at}/runs'; sed -i 1d '{at}/runs';;\n\
             'show -P NRestarts atomos-realtime.service') echo 1;;\n\
             'show -P MainPID atomos-realtime.service') echo 639;;\n\
             '-q is-active atomos-attack-'[1-4]) \
             {running};;\n\
             *) echo \"unasked: $*\" >&2; exit 2;;\nesac\n",
            at = at.display(),
            running = found.running,
        ),
        0o755,
    );
    atomos_testkit::executable::write(
        at.join("atomos-testd"),
        format!(
            "#!/bin/bash\n[ \"$*\" = 'read-journal -- --since @7 -u atomos-realtime.service -o \
             cat' ] || {{ echo \"unasked: $*\" >&2; exit 2; }}\n{read}\n",
            read = if found.read_whole {
                format!("cat '{}/journal'", at.display())
            } else {
                "echo 'atomos-testd: read-journal: journalctl left a journal file out in each \
                 of its 3 reads' >&2; exit 1"
                    .to_owned()
            },
        ),
        0o755,
    );
    let harness = format!(
        "set -u; PATH='{at}':\"$PATH\"; since=7; fail() {{ echo \"$*\"; exit 1; }}; \
         reached() {{ echo reached; }}; {ready}{beside}echo held",
        at = at.display(),
        beside = beside
            .replace(
                "/usr/lib/atomos/atomos-testd",
                &format!("{}/atomos-testd", at.display())
            )
            .replace("/proc/", &format!("{}/proc/", at.display())),
    );
    let ran = atomos_testkit::run::command("bash")
        .args(["-c", &harness])
        .output()
        .expect("bash runs");
    (
        ran.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&ran.stdout),
            String::from_utf8_lossy(&ran.stderr)
        ),
        std::fs::read_to_string(at.join("asked")).unwrap_or_default(),
    )
}

#[test]
fn the_grant_beside_a_fork_bomb_is_asked_once_it_answers_and_runs_below_the_base() {
    // Decision 0253 §6 (amended 2026-12-26), decision 0152: the grant
    // stands in the base. Requirement: the claim asks the grant once before
    // the attack, started by the bus where nothing has, and holds first,
    // once the bomb met its bound, that its process runs below `base.slice`
    // as the kernel says (cgroups(7), `/proc/<pid>/cgroup`): its canary is
    // on duty only while a thread is held, which a grant the breaker started
    // anew holds none of. Partitions: the grant unanswered as the attack was
    // to begin, busctl's words kept; no process of the grant's to place; its
    // process in the workload's slice. Technique: the claim's own words with
    // the bus's client, systemd and the process's cgroup stood in for.
    // Oracle: cgroups(7)'s `hierarchy-ID:controller-list:cgroup-path`, whose
    // v2 line is `0::<path>`.
    let (held, said, asked) = the_grant_held(&Found {
        answers: "[ \"$call\" -ne 0 ]",
        ..ANSWERING
    });
    assert!(!held, "{said}");
    assert_eq!(
        said,
        "the grant of realtime scheduling did not answer as the attack was to begin: Call failed: \
         Connection timed out\n"
    );
    assert_eq!(asked.lines().count(), 1, "{asked}");

    let (held, said, _) = the_grant_held(&Found {
        group: "",
        ..ANSWERING
    });
    assert!(!held, "{said}");
    assert_eq!(
        said,
        "the grant of realtime scheduling runs no process to place: its main process is 639\n"
    );

    let (held, said, asked) = the_grant_held(&Found {
        group: "0::/workload.slice/atomos-realtime.service",
        ..ANSWERING
    });
    assert!(!held, "{said}");
    assert_eq!(
        said,
        "the grant of realtime scheduling, process 639, runs in /workload.slice/atomos-realtime.\
         service, not below base.slice, where a flood of the workload cannot starve its canary\n"
    );
    assert_eq!(asked.lines().count(), 1, "{asked}");
}

#[test]
fn the_grant_beside_a_fork_bomb_answers_each_call_within_its_canary_s_bound_and_stays_its_run() {
    // Decision 0253 §7: the canary demotes every thread granted once it
    // goes unheard past 750 ms; a grant kept from the processors that long
    // while the workload is flooded is one whose canary was, where it is on
    // duty. Requirement: placed below the base, the grant is asked twenty
    // times once the bomb met its bound, each answer within the canary's
    // bound, the bomb still running after them; and is held to the run it
    // was and to no starvation of its canary in its journal since the
    // attack began, read whole. Partitions: all of it held; the seventh
    // call unanswered within the bound, busctl's words kept; the bomb ended
    // before the calls were; the grant started again meanwhile (killed with
    // the workload's memory); its canary found starved; its journal not
    // read whole. Technique: the claim's own words with the bus's client,
    // systemd, the process's cgroup and the journal's reader stood in for.
    // Oracle: busctl(1)'s `--timeout=`, which bounds a method call (`call`)
    // -- measured on systemd 257: `get-property` waits the bus's 25 s
    // whatever it is told, where `call` of `Properties.Get` ends unanswered
    // at the bound -- and the grant's own warning
    // (`atomos_realtime::canary::UNHEARD_WORDS`).
    assert_eq!(GRANT_ANSWERS_WITHIN_MS, 750);
    let (held, said, asked) = the_grant_held(&ANSWERING);
    assert!(held, "{said}");
    assert!(said.ends_with("held\n"), "{said}");
    let calls: Vec<&str> = asked.lines().collect();
    assert_eq!(calls.len(), 21, "{asked}");
    let property = "call org.freedesktop.RealtimeKit1 /org/freedesktop/RealtimeKit1 \
                    org.freedesktop.DBus.Properties Get ss org.freedesktop.RealtimeKit1 \
                    MaxRealtimePriority";
    assert_eq!(calls[0], format!("--system --timeout=5s {property}"));
    for call in &calls[1..] {
        assert_eq!(*call, format!("--system --timeout=750ms {property}"));
    }

    let (held, said, asked) = the_grant_held(&Found {
        answers: "[ \"$call\" -ne 7 ]",
        ..ANSWERING
    });
    assert!(!held, "{said}");
    assert_eq!(
        said,
        "the grant of realtime scheduling did not answer within 750 ms, as long as its canary \
         may go unheard, at call 7 of 20 while a fork bomb ran above it (Call failed: Connection \
         timed out); reached\n"
    );
    assert_eq!(asked.lines().count(), 8, "{asked}");

    let (held, said, _) = the_grant_held(&Found {
        after: "run-2",
        ..ANSWERING
    });
    assert!(!held, "{said}");
    assert_eq!(
        said,
        "the grant of realtime scheduling is not the run it was as the attack began: it ran as \
         run-1 and runs as run-2, started again 1 times in all\n"
    );

    let starved = "atomos-realtime: the canary went unheard for 812 ms: demoted to SCHED_OTHER \
                   thread 643 of user 36398; realtime scheduling is refused for 300 s";
    let (held, said, _) = the_grant_held(&Found {
        journal: starved,
        ..ANSWERING
    });
    assert!(!held, "{said}");
    assert_eq!(
        said,
        format!(
            "the grant of realtime scheduling found its canary starved while a fork bomb ran \
             above it: {starved}\n"
        )
    );

    let (held, said, _) = the_grant_held(&Found {
        read_whole: false,
        ..ANSWERING
    });
    assert!(!held, "{said}");
    assert_eq!(
        said,
        "the grant's journal since the attack began could not be read whole: whether it found its \
         canary starved is not known\natomos-testd: read-journal: journalctl left a journal file \
         out in each of its 3 reads\n"
    );
}

#[test]
fn the_grant_beside_a_fork_bomb_is_asked_beside_the_whole_bomb_in_a_bounded_time() {
    // The review of 2026-12-26: `systemctl is-active` of several units
    // holds where one of them is active, and busctl ran 17.4 s past its own
    // bound beside the bomb (measurement 0424). Requirement: each of the
    // bomb's four units is held to run on once the calls were answered;
    // each call ends within a second at the wall, and no call begins past
    // the calls' twenty seconds together -- the bounds the bomb's units run
    // longer by. Partitions: every unit ended; one unit of four ended; a
    // call busctl did not end; the calls' time over before the first.
    // Technique: the claim's own words with the bus's client and systemd
    // stood in for, the calls' time cut to none. Oracle: systemctl(1),
    // `is-active` -- "returns an exit code 0 if at least one is active" --
    // and timeout(1)'s `--foreground`.
    let (held, said, _) = the_grant_held(&Found {
        running: "exit 3",
        ..ANSWERING
    });
    assert!(!held, "{said}");
    assert_eq!(
        said,
        "the fork bomb's unit atomos-attack-1 ended before the grant of realtime scheduling \
         answered its 20 calls: what it answered was not asked beside the whole bomb\n"
    );

    let (held, said, _) = the_grant_held(&Found {
        running: "[ \"$3\" != atomos-attack-3 ]",
        ..ANSWERING
    });
    assert!(!held, "{said}");
    assert_eq!(
        said,
        "the fork bomb's unit atomos-attack-3 ended before the grant of realtime scheduling \
         answered its 20 calls: what it answered was not asked beside the whole bomb\n"
    );

    let (held, said, asked) = the_grant_held(&Found {
        answers: "[ \"$call\" -ne 3 ] || exec sleep 5",
        ..ANSWERING
    });
    assert!(!held, "{said}");
    assert_eq!(
        said,
        "the grant of realtime scheduling did not answer within 750 ms, as long as its canary \
         may go unheard, at call 3 of 20 while a fork bomb ran above it (busctl had not ended 1 s \
         after it began); reached\n"
    );
    assert_eq!(asked.lines().count(), 4, "{asked}");

    let (held, said, asked) = the_grant_held(&Found {
        calls_within: 0,
        ..ANSWERING
    });
    assert!(!held, "{said}");
    assert_eq!(
        said,
        "the grant of realtime scheduling answered 0 of its 20 calls in 20 seconds while a fork \
         bomb ran above it; reached\n"
    );
    assert_eq!(asked.lines().count(), 1, "{asked}");
}

#[test]
fn every_attack_runs_on_while_its_bound_is_waited_for_and_the_base_judged() {
    // The review of 2026-12-21: an attacker stopped by its own runtime
    // before the claim saw it meet its bound -- or while the base was judged
    // -- fails the claim for a reason that is not the base's. Each attack's
    // units run at least ten seconds longer than all the claim waits for,
    // one after the other, at the longest: an attack that waits for its
    // bound while its attacker advances, `$outer` seconds at most, runs its
    // units `$outer` and more; one that waits a time, that time and more.
    // A machine with a desktop session as well, whose grant of realtime
    // scheduling is asked beside the catalogue's fork bomb: each of its
    // waits bounded, and its calls by a deadline (the review of 2026-12-26:
    // busctl ran 17.4 s past its own bound beside the bomb, measurement
    // 0424).
    let desktop = format!(
        "pools:\n  - name: data\n    disks: 1\n    datasets:\n      - name: srv\n        \
         path: /srv\n{A_DESKTOP}"
    );
    let attacks: Vec<_> = derive(&built(&desktop))
        .into_iter()
        .filter(|claim| claim.id.starts_with("exhaustion:"))
        .collect();
    assert!(
        attacks
            .iter()
            .any(|claim| claim.id == "exhaustion:realtime_grant_beside_fork_bomb"),
        "{:?}",
        attacks.iter().map(|claim| &claim.id).collect::<Vec<_>>()
    );
    for claim in attacks {
        let (Check::CommandSucceeds { argv } | Check::Attack { argv, .. }) = &claim.check else {
            panic!("{:?}", claim.check);
        };
        let script = argv.last().expect("a script");
        // The seconds after each command `word` -- where it is a command,
        // not a word of what a failure says -- past its `--foreground`; but
        // for the cleanup's asks of systemd, which run once the attack is
        // over.
        let after = |word: &str| -> Vec<u32> {
            [format!("; {word} "), format!("{{ {word} ")]
                .iter()
                .flat_map(|command| script.split(command.as_str()).skip(1))
                .filter_map(|rest| {
                    let mut words = rest
                        .split_whitespace()
                        .skip_while(|option| *option == "--foreground");
                    let seconds = words.next()?;
                    (words.next() != Some("systemctl")).then_some(seconds)
                })
                .filter_map(|seconds| seconds.parse().ok())
                .collect()
        };
        // Each attack's units' runtime, its second argument: a number of
        // seconds, or `$outer` and a number besides.
        let runs: Vec<(bool, u32)> = script
            .split("; attack ")
            .skip(1)
            .filter_map(|rest| rest.split_whitespace().nth(1))
            .filter_map(|runtime| match runtime.strip_prefix("$((outer+") {
                Some(besides) => besides
                    .strip_suffix("))")
                    .and_then(|seconds| seconds.parse().ok())
                    .map(|seconds| (true, seconds)),
                None => runtime.parse().ok().map(|seconds| (false, seconds)),
            })
            .collect();
        assert!(!runs.is_empty(), "{} attacks", claim.id);
        // A deadline the script sets itself, `<what>_end=$((SECONDS + N))`,
        // past which it begins nothing more -- not the time of the next
        // spawn the wait schedules (`next=`), which waits for nothing: the
        // prelude's `within` counts its own by its first argument, above.
        let deadlines: Vec<u32> = script
            .split("_end=$((SECONDS + ")
            .skip(1)
            .filter_map(|rest| rest.split_once("))"))
            .filter_map(|(seconds, _)| seconds.parse().ok())
            .collect();
        let waited: u32 = [after("within"), after("timeout"), deadlines]
            .concat()
            .iter()
            .sum();
        for (outer, runtime) in runs {
            if outer {
                assert!(
                    script.contains("until ") && script.contains("-lt \"$outer\""),
                    "{}: its attackers run $outer and more, and it waits $outer at most",
                    claim.id
                );
            }
            assert!(
                runtime >= waited + 10,
                "{}: its attackers run {}{runtime} seconds, and it waits {}{waited} at the longest",
                claim.id,
                if outer { "$outer and " } else { "" },
                if outer { "$outer and " } else { "" },
            );
        }
    }
}

/// The script of `exhaustion:disk_fill` on a machine whose pool `data`
/// holds the journal, what it prints under `/run` printed under `at`.
fn disk_fill_script(at: &std::path::Path) -> String {
    let claims = derive(&built(
        "pools:\n  - name: data\n    disks: 1\n    datasets:\n      - name: srv\n        \
         path: /srv\n",
    ));
    let claim = claims
        .iter()
        .find(|claim| claim.id == "exhaustion:disk_fill")
        .expect("exhaustion:disk_fill claimed on a pool");
    let Check::Attack { argv, .. } = &claim.check else {
        panic!("{:?}", claim.check);
    };
    argv.last().expect("a script").replace(
        "/run/atomos-attack-probe",
        &at.join("said").display().to_string(),
    )
}

/// The words of [`disk_fill_script`] that write every place whose room the
/// pool keeps and judge each: from the probe, `probe()`, up to the
/// journal's rotation after them.
fn disk_fill_writers(at: &std::path::Path) -> String {
    between(&disk_fill_script(at), "probe() {", "inode() {").to_owned()
}

/// The words with which [`disk_fill_writers`] runs over the places under
/// `at`, each the directory of its own name: the kernel's mounts stood in
/// for by a `findmnt` that names each, ZFS's statistics by commands that
/// say nothing, the journal's, the keyring's and the timers' places kept,
/// as `reserved` names those beside the journal's, and the claim's `fail`
/// and `noted` as `fail` and `noted` say.
fn writers_stood_in(at: &std::path::Path, reserved: &str, fail: &str, noted: &str) -> String {
    format!(
        "findmnt() {{ echo \"{at}/${{3#data/atomos-}}\"; }}; zfs() {{ :; }}; \
         zpool() {{ :; }}; du() {{ :; }}; noted() {{ {noted}; }}; fail() {{ {fail}; }}; \
         reserved='{reserved}'; {writers}",
        at = at.display(),
        writers = disk_fill_writers(at),
    )
}

/// [`writers_stood_in`] after the claim's own end on exit and on its
/// `TERM` (`taken`, as [`disk_fill_script`] sets it), its cleanup of the
/// layers stood in for by one that does nothing and the journal's place by
/// one that holds nothing.
fn ended_as_the_claim_ends(at: &std::path::Path) -> String {
    format!(
        "cleanup() {{ :; }}; journaled={at}/nowhere; zfs() {{ :; }}; zpool() {{ :; }}; \
         {taken}{writers}",
        at = at.display(),
        taken = between(&disk_fill_script(at), "taken() {", "most="),
        writers = writers_stood_in(at, "", "exit 1", ":"),
    )
}

/// What [`disk_fill_writers`] did over the places `places` under `at` (the
/// journal's, the keyring's and the timers' kept, [`writers_stood_in`]), every
/// rename a writer made noted in `at`'s `renamed`, and the claim's `fail`
/// saying how many of the jobs the claim started were still running then,
/// as the claim's end says it after its judgement. Run under a minute's
/// `timeout`; whether it held, and what it printed.
fn written_over(at: &std::path::Path, places: &[&str]) -> (bool, String) {
    for place in places {
        std::fs::create_dir(at.join(place)).expect("a place the pool keeps");
    }
    let ran = atomos_testkit::run::command("timeout")
        .args([
            "60",
            "bash",
            "-c",
            &format!(
                "mv() {{ command mv \"$@\" && echo \"${{2%/*}}\" >> {at}/renamed; }}; {claim}\
                 echo \"running $(jobs -pr | wc -l)\"",
                at = at.display(),
                claim = writers_stood_in(
                    at,
                    "data/atomos-keyring data/atomos-timers",
                    "echo \"failed: $*\"; echo \"running $(jobs -pr | wc -l)\"; exit 1",
                    "echo \"noted $*\"",
                ),
            ),
        ])
        .env("LC_ALL", "C")
        .output()
        .expect("bash runs");
    (
        ran.status.success(),
        String::from_utf8_lossy(&ran.stdout).into_owned(),
    )
}

/// Verifies: REQ-BOOT-270. Technique: partition, fault-injection. Oracle: observation.
///
/// What decides it: bash's own table of the jobs it runs (`jobs -pr`),
/// read as the claim fails or ends, and the renames each place took, the
/// claim's twelve rounds.
/// QA's effect run of 2026-12-31 on d2e9486d5de as the case: the breaking
/// round's broken ask failed at the journal's place and left the keyring's,
/// the timers' and timesync's writers writing beside the ask after its
/// mend, one of which took that ask's file from under its `mv`.
/// Partitions: the journal's place refused (no such directory), and every
/// place taking its writes.
#[test]
fn every_writer_of_the_full_pool_has_ended_before_a_place_is_judged() {
    let refused = tempfile::tempdir().expect("a directory");
    let (held, said) = written_over(refused.path(), &["keyring", "timers"]);
    let lines: Vec<&str> = said.lines().collect();
    assert!(!held, "{said}");
    let [failed, running] = lines.as_slice() else {
        panic!("the failure and the jobs then, a line each: {said}");
    };
    assert!(
        failed.starts_with(
            "failed: data/atomos-journal, whose room the pool keeps, took no write once the \
             pool was filled"
        ) && failed.contains("said dd: failed to open"),
        "{said}"
    );
    assert_eq!(*running, "running 0", "{said}");
    let renamed = std::fs::read_to_string(refused.path().join("renamed")).expect("renames");
    for place in ["keyring", "timers"] {
        let at = refused.path().join(place).display().to_string();
        assert_eq!(
            renamed.lines().filter(|line| *line == at).count(),
            12,
            "{place}: {renamed}"
        );
        assert_eq!(
            std::fs::read_dir(refused.path().join(place))
                .expect("the place")
                .count(),
            0,
            "{place}'s probe files taken away by its writer"
        );
    }
    for place in ["journal", "keyring", "timers"] {
        assert!(
            !refused.path().join(format!("said.atomos-{place}")).exists(),
            "what {place}'s writer said taken away"
        );
    }
    let taken = tempfile::tempdir().expect("a directory");
    let (held, said) = written_over(taken.path(), &["journal", "keyring", "timers"]);
    assert!(held, "{said}");
    assert_eq!(
        said,
        "noted with the pool filled from above, data/atomos-journal took 12 files made, \
         written, synced and renamed, every other place written at once\n\
         noted with the pool filled from above, data/atomos-keyring took 12 files made, \
         written, synced and renamed, every other place written at once\n\
         noted with the pool filled from above, data/atomos-timers took 12 files made, \
         written, synced and renamed, every other place written at once\nrunning 0\n"
    );
}

/// Verifies: REQ-BOOT-270. Technique: partition, fault-injection. Oracle: reference.
///
/// What decides it: fifo(7) -- an opening for reading waits for a writer,
/// and a writer's block reaches the reader -- counted by `wc -c`; and
/// timeout(1), which sends its signal to the process group it made.
///
/// The prelude's rule for a `timeout` inside a claim, held by the full pool's
/// writers: each `dd` in the claim's own process group, so that the `TERM` the
/// claim's `timeout` sends its group ends a write held on the pool with the
/// claim (roadmap M4.249: a `timeout` of its own group outlived the claim for
/// its twenty seconds); and the claim's end on its `TERM`, `taken`, which takes
/// away the files of every writer's place and what it said, the claim's own
/// shell alone. A write that cannot end of itself: the probe's file a FIFO no
/// one reads, whose opening `dd` waits in. The claim runs under a `timeout` of
/// its own as the test daemon runs it, its end on exit and on `TERM` as it sets
/// them, and is signalled once a `dd` is among its descendants -- the kernel's
/// list of each task's children (`/proc/<pid>/task/<tid>/children`, proc(5)),
/// from the claim's own process down -- so that its inner `timeout` has made
/// what group it makes. Partitions: the FIFO read while the claim writes -- the
/// control: the write reaches its reader; read once the claim's group was sent
/// its `TERM`; and a write the `TERM` cannot end, as OpenZFS holds one in the
/// kernel (a `dd` that ignores it): the claim answers with no file of its
/// writer's left, neither in the place nor what it said, so that nothing of it
/// is taken from the ask after it, while the write itself still reaches the
/// FIFO's reader after the claim's end. The FIFO is read by a name of its own,
/// a link, which the claim's taking away of the place's files leaves. Every
/// `rm` is two seconds slow to take a writer's file in the making away, so that
/// one the claim's own shell does not run before it answers -- a writer's end
/// on exit, which the claim's `TERM` runs and the writer's death leaves running
/// (6 of 12 runs of this test with it on atomos-build19, 2026-12-31) -- leaves
/// the file when the claim answered.
#[test]
fn the_claim_s_timeout_ends_a_write_held_on_the_full_pool() {
    for (case, ended, held, said) in [
        ("read while the claim writes", false, false, "4096"),
        (
            "read once the claim's group was ended",
            true,
            false,
            "left 0 said 0\n0",
        ),
        (
            "a write the TERM does not end, read once the claim ended",
            true,
            true,
            "left 0 said 0\n4096",
        ),
    ] {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        std::fs::create_dir(at.join("journal")).expect("the journal's place");
        let tools = at.join("tools");
        std::fs::create_dir(&tools).expect("a directory for the stand-ins");
        // `rm` as found after the stand-ins' own directory, two seconds slow
        // to take a writer's file in the making away.
        atomos_testkit::executable::write(
            tools.join("rm"),
            "#!/bin/sh\nfor word in \"$@\"; do case $word in *.atomos-attack-probe.new) sleep 2 \
             ;; esac; done\nPATH=${PATH#*:} exec rm \"$@\"\n",
            0o755,
        );
        if held {
            // `dd` as found after the stand-in's own directory, ignoring the
            // `TERM` as a write OpenZFS holds does.
            atomos_testkit::executable::write(
                tools.join("dd"),
                "#!/bin/sh\ntrap '' TERM\nPATH=${PATH#*:} exec dd \"$@\"\n",
                0o755,
            );
        }
        let script = format!(
            "mkfifo {at}/journal/.atomos-attack-probe.new && ln \
             {at}/journal/.atomos-attack-probe.new {at}/held || exit 2; \
             timeout 60 bash -c \"$0\" & claim=$!; \
             below() {{ local child; for child in $(cat /proc/$1/task/*/children); do echo \
             \"$child\"; below \"$child\"; done; }}; \
             writing() {{ local pid; for pid in $(below $claim); do [ \"$(cat /proc/$pid/comm)\" \
             != dd ] || return 0; done; return 1; }} 2>/dev/null; \
             end=$((SECONDS + 30)); until writing; do [ $SECONDS -lt $end ] || {{ echo 'no dd \
             within 30 s'; exit 2; }}; sleep 0.1; done; \
             if {ended}; then kill -TERM $claim; wait $claim; echo \"left $(ls -A {at}/journal | \
             wc -l) said $(ls {at} | grep -c '^said')\"; fi; \
             timeout 5 cat {at}/held | wc -c; wait",
            at = at.display(),
        );
        let ran = atomos_testkit::run::command("timeout")
            .args(["90", "bash", "-c", &script, &ended_as_the_claim_ends(at)])
            .env("LC_ALL", "C")
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    tools.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .output()
            .expect("bash runs");
        assert_eq!(
            String::from_utf8_lossy(&ran.stdout).trim(),
            said,
            "{case}: {}",
            String::from_utf8_lossy(&ran.stderr)
        );
    }
}

/// Verifies: REQ-BOOT-270. Technique: partition, fault-injection. Oracle: reference.
///
/// What decides it: bash(1) -- a job started with `&` a copy of the shell
/// as it stood then, its variables with it; the claim's `TERM` run between
/// two commands; under `set -u`, which the claim's prelude sets, an element
/// of an array not set an error that ends the shell -- and the commands the
/// claim's end asked of OpenZFS, in their order.
///
/// The claim's end, `taken`, takes away the files of every place a writer
/// was started in, the writer's process noted or not: a `TERM` after a
/// writer's start and before its process was noted left its place's file
/// and what it said behind, and one that ended the claim's end on a place
/// not noted (`set -u`) left the attacker's blocks to the unit that mends
/// the rooms unsynced. Partitions: the journal's writer, which says what it
/// found of its place noted as it started (its `timeout` stood in for, so
/// that the writer says it and stops); and the claim's end after a writer
/// started in timesync's place whose process was not noted, with a place
/// started that was never noted beside it. Stood in for: the kernel's
/// mounts, the cleanup of the layers, ZFS's commands, which say what they
/// were asked.
#[test]
fn the_claim_s_end_takes_every_place_a_writer_was_started_in_away() {
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    std::fs::create_dir(at.join("journal")).expect("the journal's place");
    let ran = atomos_testkit::run::command("timeout")
        .args([
            "60",
            "bash",
            "-c",
            &format!(
                "timeout() {{ echo \"place ${{placed[$kept]:-none}} started${{started:-}}\"; \
                 return 1; }}; {claim}",
                claim = writers_stood_in(at, "", "echo \"$*\"; exit 1", ":"),
            ),
        ])
        .env("LC_ALL", "C")
        .output()
        .expect("bash runs");
    let said = String::from_utf8_lossy(&ran.stdout);
    assert!(
        said.contains(&format!(
            "said place {}/journal started data/atomos-journal;",
            at.display()
        )),
        "{said}{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let place = at.join("timesync");
    std::fs::create_dir(&place).expect("timesync's place");
    for file in [
        place.join(".atomos-attack-probe"),
        place.join(".atomos-attack-probe.new"),
        at.join("said.atomos-timesync"),
    ] {
        std::fs::write(file, "").expect("a writer's file");
    }
    let script = format!(
        "set -u; cleanup() {{ :; }}; zfs() {{ :; }}; zpool() {{ echo \"zpool $*\"; }}; \
         journaled={at}/nowhere; {taken}declare -A placed; placed[data/atomos-timesync]={place}; \
         started=' data/atomos-unplaced data/atomos-timesync'; writers=; exit 0",
        at = at.display(),
        place = place.display(),
        taken = between(&disk_fill_script(at), "taken() {", "most="),
    );
    let ran = atomos_testkit::run::command("timeout")
        .args(["60", "bash", "-c", &script])
        .env("LC_ALL", "C")
        .output()
        .expect("bash runs");
    assert_eq!(
        String::from_utf8_lossy(&ran.stdout),
        "zpool wait -t free data\nzpool sync data\nzpool sync data\n",
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert_eq!(
        std::fs::read_dir(&place).expect("the place").count(),
        0,
        "timesync's place emptied"
    );
    assert!(
        !at.join("said.atomos-timesync").exists(),
        "what timesync's writer said taken away"
    );
}

/// Verifies: REQ-BOOT-270. Technique: exhaustive. Oracle: reference.
///
/// What decides it: timeout(1) -- without `--foreground` it makes a process
/// group of its own, which the `TERM` the claim's `timeout` sends the
/// claim's group does not reach -- over every script derived.
/// Every `timeout` a claim about the base keeping serving runs inside
/// itself runs in the claim's own group (`--foreground`), the claim's own
/// outer `timeout` its argument vector's: on a machine with a pool, every
/// claim of the layers and every attack.
#[test]
fn every_timeout_inside_a_claim_of_the_layers_runs_in_the_claim_s_group() {
    let claims = super::layers::layered(
        "pools:\n  - name: data\n    disks: 1\n    datasets:\n      - name: srv\n        \
         path: /srv\n",
    );
    let mut inside = 0;
    for claim in super::layers::scripted(&claims) {
        let script = super::layers::script_in(&claims, &claim.id);
        let run = timeouts_run(script);
        let own: Vec<&&str> = run
            .iter()
            .filter(|options| !options.contains("--foreground"))
            .collect();
        assert!(
            own.is_empty(),
            "{}: timeouts of their own group: {own:?}",
            claim.id
        );
        inside += run.len();
    }
    assert!(inside >= 10, "{inside} timeouts inside the claims");
}

/// The options of every `timeout` that `script` runs, each as written from
/// the word `timeout` up to its duration: a `timeout` a word of options --
/// words begun with `-`, and the word after `-k` and `-s`, which take one
/// -- then a duration (a digit, a point or a variable, quoted or not)
/// follow; any other `timeout `, a word of the claim's text, is none.
fn timeouts_run(script: &str) -> Vec<&str> {
    let mut run = Vec::new();
    for (at, _) in script.match_indices("timeout ") {
        let rest = &script[at + "timeout ".len()..];
        let mut words = rest.split(' ');
        let mut taken = 0;
        let duration = loop {
            let Some(word) = words.next() else {
                break None;
            };
            taken += word.len() + 1;
            match word {
                "-k" | "-s" => taken += words.next().map_or(0, |word| word.len() + 1),
                word if word.starts_with('-') => {}
                word => break Some(word),
            }
        };
        if duration.is_some_and(|word| {
            word.trim_start_matches(['"', '\''])
                .starts_with(|first: char| first.is_ascii_digit() || first == '$' || first == '.')
        }) {
            run.push(&script[at..(at + "timeout ".len() + taken).min(script.len())]);
        }
    }
    run
}

/// Verifies: REQ-BOOT-270. Technique: partition. Oracle: reference.
///
/// What decides it: timeout(1)'s synopsis, `timeout [OPTION] DURATION
/// COMMAND`, `-k` and `-s` each taking a word of its own.
#[test]
fn a_timeout_run_is_read_with_its_options_and_a_word_of_text_is_none() {
    // Partitions: no option, one of `--foreground`, options that take a
    // word of their own (`-k`, `-s`), one written with `=`, the duration a
    // variable, quoted or begun with a point, and the word in the claim's
    // text.
    for (script, run) in [
        ("timeout 5 dd", vec!["timeout 5 "]),
        ("timeout --foreground 5 dd", vec!["timeout --foreground 5 "]),
        ("timeout -k 2 10 dd", vec!["timeout -k 2 10 "]),
        ("timeout -s KILL 5 dd", vec!["timeout -s KILL 5 "]),
        (
            "timeout --kill-after=3 5 dd",
            vec!["timeout --kill-after=3 5 "],
        ),
        (
            "timeout --foreground -k 2 $wait dd",
            vec!["timeout --foreground -k 2 $wait "],
        ),
        (
            "fail \"its timeout ended it\"; timeout 5 x",
            vec!["timeout 5 "],
        ),
        ("timeout \"$2\" getent hosts x", vec!["timeout \"$2\" "]),
        ("timeout '5' dd", vec!["timeout '5' "]),
        ("timeout .5 dd", vec!["timeout .5 "]),
    ] {
        assert_eq!(timeouts_run(script), run, "{script}");
    }
}

/// Verifies: open-reds bc1cd99fdb, the coordinator's ruling of 2026-12-31
/// that `exhaustion:disk_fill` takes its bound from journald's setting.
/// Technique: partition, boundary. Oracle: specification.
///
/// What decides it: systemd 257.13's `journal_default_metrics`
/// (`src/libsystemd/sd-journal/journal-file.c`): told no `SystemMaxUse=`,
/// journald keeps at most a tenth of `f_frsize * f_blocks` of its
/// filesystem, rounded up to a page, between `MAX_USE_LOWER`, 1 MiB, and
/// `MAX_USE_UPPER`, 4 GiB. The case: QEMU, 2026-12-31, `backed_up::`, where
/// `exhaustion:log_flood` pushed journald's own words of its most out of a
/// journal kept in memory, and the claim failed with no most to read.
#[test]
fn disk_fill_reckons_journald_s_most_by_its_setting_and_reads_nothing_it_said() {
    // Partitions: a filesystem whose tenth is a whole page, one whose tenth
    // is rounded up to the next, one below the least, one above the most;
    // journald told a most of its own; the journal's dataset mounted
    // nowhere. The two last reckon none, which the claim fails on.
    let claims = derive(&built(
        "pools:\n  - name: data\n    disks: 1\n    datasets:\n      - name: srv\n        \
         path: /srv\n",
    ));
    let claim = claims
        .iter()
        .find(|claim| claim.id == "exhaustion:disk_fill")
        .expect("exhaustion:disk_fill claimed on a pool");
    let Breaker::Commands { breaks, .. } = &claim.breaker else {
        panic!("{:?}", claim.breaker);
    };
    let set = " && [ -n \"$most\" ] && zfs set reservation=$most data/atomos-journal";
    let most = breaks
        .strip_prefix("most=")
        .and_then(|rest| rest.strip_suffix(set))
        .unwrap_or_else(|| panic!("{breaks}"));
    assert!(!most.contains("-u systemd-journald"), "{most}");
    for (told, mounted, statvfs, reckoned) in [
        ("", "/var/log/journal", "4096 2621440", "1073741824"),
        ("", "/var/log/journal", "1 104857700", "10489856"),
        ("", "/var/log/journal", "512 3", "1048576"),
        ("", "/var/log/journal", "4096 1073741824", "4294967296"),
        ("SystemMaxUse=1G", "/var/log/journal", "4096 2621440", ""),
        ("", "", "4096 2621440", ""),
    ] {
        let ran = atomos_testkit::run::command("bash")
            .args([
                "-c",
                &format!(
                    "systemd-analyze() {{ echo '[Journal]'; echo '{told}'; }}; findmnt() {{ \
                     [ \"$3\" = data/atomos-journal ] && echo '{mounted}'; }}; stat() {{ [ \
                     \"$1 $2 $3\" = \"-f -c %S %b\" ] && [ -n \"$4\" ] && echo '{statvfs}'; }}; \
                     printf '%s' {most}"
                ),
            ])
            .env("LC_ALL", "C")
            .output()
            .expect("bash runs");
        assert_eq!(
            String::from_utf8_lossy(&ran.stdout),
            reckoned,
            "told {told:?}, mounted at {mounted:?}, statvfs {statvfs}: {}",
            String::from_utf8_lossy(&ran.stderr)
        );
    }
}
