// SPDX-License-Identifier: Apache-2.0

//! How an attack of the exhaustion catalogue waits for its attacker to meet
//! its bound: while the attacker advances, not for a time. And the grant of
//! realtime scheduling beside the catalogue's fork bomb: answering within
//! its canary's bound, the same run throughout.

use atomos_config::expectations::{Breaker, Check, GRANT_ANSWERS_WITHIN_MS, Level, derive};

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
    let Check::Attack { argv } = &claim.check else {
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
    let directory = tempfile::tempdir().expect("a directory");
    let ran = atomos_testkit::run::command("bash")
        .args(["-c", &waiting(directory.path(), step, outer)])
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
fn waiting(work: &std::path::Path, step: &str, outer: u32) -> String {
    let script = attack_script("exhaustion:memory_bomb");
    let met = between(&script, "met() { echo", "cleanup; sentinel");
    let sized = between(&script, "sized() {", "mebibytes=$((");
    let advancing = between(&script, "queued() {", "attack 4 ");
    let wait = between(&script, "next=$((SECONDS", "noted \"the bound was met");
    for (file, text) in [
        ("memory.current", "1000\n"),
        ("memory.swap.current", "0\n"),
        ("pids.current", "10\n"),
        ("pids.events", "max 0\n"),
        ("memory.events", "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n"),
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
         spawns() {{ :; }}; since=$(date +%s); tick=0; \
         put() {{ echo \"$2\" > \"$work/$1\"; }}; \
         grow() {{ put \"$1\" $(( $(cat \"$work/$1\") + $2 )); }}; \
         sleep() {{ tick=$((tick + 1)); SECONDS=$((SECONDS + 1)); {step}; }}; \
         {met}{sized}bounds=$(met); outer={outer}; {advancing}{wait}echo met",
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
    let high = "printf 'high 1\\nmax 0\\noom_kill 0\\n' > \"$work/memory.events\"";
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
            "the workload's slice never met a bound: the attacker was not the one throttled or \
             killed: the attacker stood still 20 seconds; the workload held 2000 bytes and 10 \
             tasks at its most",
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
            "the attacker still advanced after 60 seconds",
        ),
    ] {
        let (ended, printed) = waited_for(&step, outer);
        assert_eq!(ended, held, "{partition}: {printed}");
        assert!(printed.contains(said), "{partition}: {printed}");
    }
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
         said() {{ :; }}; since=$(date +%s); most=524288; outer=52; \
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
    assert_eq!(claim.origin.field, "desktop");
    let Check::Attack { argv } = &claim.check else {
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
    let Breaker::Commands { breaks, mends } = &claim.breaker else {
        panic!("broken by commands: {:?}", claim.breaker);
    };
    assert!(
        breaks.starts_with("mkdir -p '/run/systemd/system/atomos-realtime.service.d' && ")
            && breaks.contains("Slice=workload.slice")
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
    let beside = between(&script, "grant_pid=$(", "lost=$(kept ");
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
            "#!/bin/bash\n[ \"$*\" = 'read-journal --since @7 -u atomos-realtime.service -o \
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
    // (`atomos_realtime::canary::UNHEARD`).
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
