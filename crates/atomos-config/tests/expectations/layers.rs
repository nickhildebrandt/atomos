// SPDX-License-Identifier: Apache-2.0

//! The layers' claims and the catalogue of exhaustion attacks (decision
//! 0152): on every image, the attack on the pool where there is one, and
//! each one's script bash reads as a script.

use atomos_config::expectations::{Breaker, Check, Expectation, derive};
use indoc::indoc;

use super::built;

/// A machine with one pool, which holds its journal.
const POOLED: &str = indoc! {"
    pools:
      - name: data
        disks: 1
        mirrored: false
        datasets:
          - name: srv
            path: /srv
"};

/// The claims of the layers and the catalogue `source` implies.
fn layered(source: &str) -> Vec<Expectation> {
    derive(&built(source))
        .into_iter()
        .filter(|claim| claim.id.starts_with("layers:") || claim.id.starts_with("exhaustion:"))
        .collect()
}

#[test]
fn every_image_is_claimed_to_keep_its_base_and_the_pool_s_room_only_where_it_has_one() {
    let ids = |claims: &[Expectation]| {
        claims
            .iter()
            .map(|claim| claim.id.clone())
            .collect::<Vec<_>>()
    };
    let inside = [
        "layers:floor",
        "layers:workload_bounded",
        "layers:lower_layers_serve",
        "exhaustion:fork_bomb",
        "exhaustion:thread_bomb",
        "exhaustion:memory_bomb",
        "exhaustion:file_descriptors",
        "exhaustion:log_flood",
        "exhaustion:memory_files",
    ];
    assert_eq!(ids(&layered("")), inside, "a machine without a pool");
    let pooled = layered(POOLED);
    assert_eq!(
        ids(&pooled),
        [&inside[..], &["exhaustion:disk_fill"]].concat(),
        "a machine with one"
    );
    let filled = pooled
        .iter()
        .find(|claim| claim.id == "exhaustion:disk_fill")
        .expect("the pool's claim");
    // Broken by the journal's room without the room of journald's writes
    // above what it fills, as the machine's pool gives it, every other
    // place's left as it is.
    let Breaker::Commands { breaks, .. } = &filled.breaker else {
        panic!("{:?}", filled.breaker);
    };
    assert_eq!(
        *breaks,
        format!(
            "size=$(zpool get -Hp -o value size data) && {} && zfs set \
             reservation=$(($(zfs get -Hp -o value reservation data/atomos-journal) - room)) \
             data/atomos-journal",
            atomos_config::schema::storage::journal_reservation_said()
        )
    );
}

#[test]
fn every_claim_that_freezes_kills_or_starves_the_workload_is_an_attack() {
    // Decision 0152, amended 2026-12-25: an attack is asked only in the
    // attack round, so a claim that acts on the workload to prove itself is
    // of the attack's kind -- by what it does, not by its name: the kill
    // claim of the layers' and every attack of the catalogue, and no other
    // claim of the machine's.
    let claims = derive(&built(POOLED));
    // A freeze, a kill, or an attack's units started -- the prelude every
    // claim of the layers' shares defines `attack` and ends its units, and
    // neither is an act.
    let acts = |argv: &[String]| {
        let script = argv.join(" ");
        ["systemctl freeze", "systemctl kill", "; attack "]
            .iter()
            .any(|act| script.contains(act))
    };
    let mut attacks = Vec::new();
    for claim in &claims {
        match &claim.check {
            Check::Attack { argv } => {
                assert!(acts(argv), "{} attacks nothing", claim.id);
                attacks.push(claim.id.as_str());
            }
            Check::CommandSucceeds { argv }
            | Check::CommandOutputContains { argv, .. }
            | Check::CommandOutputExcludes { argv, .. }
            | Check::CommandRefused { argv, .. } => {
                assert!(!acts(argv), "{} attacks and is no attack", claim.id);
            }
            _ => {}
        }
    }
    assert_eq!(
        attacks,
        [
            "layers:lower_layers_serve",
            "exhaustion:fork_bomb",
            "exhaustion:thread_bomb",
            "exhaustion:memory_bomb",
            "exhaustion:file_descriptors",
            "exhaustion:log_flood",
            "exhaustion:memory_files",
            "exhaustion:disk_fill",
        ]
    );
}

#[test]
fn the_kill_claim_starts_again_each_unit_that_ran_or_waited_for_its_restart() {
    // The cluster's QEMU run of 2026-12-25: k3s, killed by the attack
    // before and waiting for its restart as `layers:lower_layers_serve`
    // began, had no cgroup of its own then, was stopped with the workload,
    // and never started again. The claim's own function, run with systemd
    // stood in for: every service of the workload's slice and the slices
    // beneath it that runs, starts or waits for its restart -- and none of
    // the base's, none stopped or failed, none made for a while.
    let claims = layered("");
    let script = script_in(&claims, "layers:lower_layers_serve");
    let units = script
        .split_once("workload_units() {")
        .and_then(|(_, rest)| rest.split_once("}; upper="))
        .map(|(body, _)| format!("workload_units() {{{body}}}"))
        .expect("the claim's function");
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    atomos_testkit::executable::write(
        at.join("systemctl"),
        indoc! {r"
            #!/bin/sh
            case $1 in
            list-units) printf '%s\n' 'k3s.service loaded activating auto-restart k3s' \
              'web.service loaded active running web' 'pod.service loaded activating start pod' \
              'done.service loaded inactive dead done' 'broken.service loaded failed failed broken' \
              'journald.service loaded active running journal' 'run-u7.service loaded active running x' ;;
            show) printf '%s\n' 'Id=k3s.service' 'Slice=workload.slice' 'ActiveState=activating' \
              'SubState=auto-restart' 'Transient=no' '' 'Id=web.service' 'Slice=workload.slice' \
              'ActiveState=active' 'SubState=running' 'Transient=no' '' 'Id=pod.service' \
              'Slice=workload-pods.slice' 'ActiveState=activating' 'SubState=start' 'Transient=no' '' \
              'Id=done.service' 'Slice=workload.slice' 'ActiveState=inactive' 'SubState=dead' \
              'Transient=no' '' 'Id=broken.service' 'Slice=workload.slice' 'ActiveState=failed' \
              'SubState=failed' 'Transient=no' '' 'Id=journald.service' 'Slice=base-storage.slice' \
              'ActiveState=active' 'SubState=running' 'Transient=no' '' 'Id=run-u7.service' \
              'Slice=workload.slice' 'ActiveState=active' 'SubState=running' 'Transient=yes' ;;
            esac
        "},
        0o755,
    );
    let path = format!(
        "{}:{}",
        at.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let ran = atomos_testkit::run::command("bash")
        .args(["-c", &format!("{units}; workload_units")])
        .env("PATH", path)
        .output()
        .expect("bash runs");
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&ran.stdout),
        "k3s.service\nweb.service\npod.service\n"
    );
}

#[test]
fn every_claim_s_script_is_one_line_bash_reads_and_a_timeout_ends() {
    for claim in layered(POOLED) {
        let (Check::CommandSucceeds { argv } | Check::Attack { argv }) = &claim.check else {
            panic!("{} asks a command: {:?}", claim.id, claim.check);
        };
        let [timeout, seconds, shell, flag, script] = argv.as_slice() else {
            panic!("{} runs one script under a timeout: {argv:?}", claim.id);
        };
        assert_eq!(
            (timeout.as_str(), shell.as_str(), flag.as_str()),
            ("timeout", "bash", "-c"),
            "{}",
            claim.id
        );
        assert!(
            seconds
                .parse::<u32>()
                .is_ok_and(|seconds| (30..=120).contains(&seconds)),
            "{} is given {seconds} seconds",
            claim.id
        );
        // The daemon says a failed claim's command and what it printed on
        // one line: a line break in the script would cut off why it failed.
        assert!(!script.contains('\n'), "{} is one line", claim.id);
        let read = atomos_testkit::run::command("bash")
            .args(["-n", "-c", script])
            .output()
            .expect("bash runs");
        assert!(
            read.status.success(),
            "{}: bash does not read its script: {}",
            claim.id,
            String::from_utf8_lossy(&read.stderr)
        );
    }
}

#[test]
fn filled_files_in_memory_note_whether_the_base_could_still_write_there() {
    // The review of 2026-12-21: the base shares `/tmp` and `/dev/shm` with
    // the workload, and is refused there once the workload filled them; the
    // claim measures it on every image, noted and not held, until each
    // layer has its own (roadmap M4.89).
    let claims = layered("");
    let filled = claims
        .iter()
        .find(|claim| claim.id == "exhaustion:memory_files")
        .expect("claimed");
    let (Check::CommandSucceeds { argv } | Check::Attack { argv }) = &filled.check else {
        panic!("{:?}", filled.check);
    };
    let script = argv.last().expect("a script");
    let probe = "for at in /tmp /dev/shm; do if head -c 4096 /dev/zero > $at/atomos-layers-probe";
    let asked = script.find(probe).expect("the base's write asked");
    let judged = script
        .find("the base could not start a process")
        .expect("the base judged");
    assert!(judged < asked, "asked while the attack is at its worst");
    let noted = &script[asked..];
    for said in [
        "took a write of the base's",
        "refused a write of the base's",
    ] {
        assert!(noted.contains(&format!("noted \"$at {said}")), "{said}");
    }
    assert!(
        !noted[..noted.find("done;").expect("one loop")].contains("fail "),
        "noted, not held"
    );
}

#[test]
fn every_attack_runs_on_while_its_bound_is_waited_for_and_the_base_judged() {
    // The review of 2026-12-21: an attacker stopped by its own runtime
    // before the claim saw it meet its bound -- or while the base was judged
    // -- fails the claim for a reason that is not the base's. Each attack's
    // units run at least ten seconds longer than all the claim waits for,
    // one after the other, at the longest.
    for claim in layered(POOLED)
        .into_iter()
        .filter(|claim| claim.id.starts_with("exhaustion:"))
    {
        let (Check::CommandSucceeds { argv } | Check::Attack { argv }) = &claim.check else {
            panic!("{:?}", claim.check);
        };
        let script = argv.last().expect("a script");
        // The seconds after each command `word` -- where it is a command,
        // not a word of what a failure says -- or, after `attack`, its
        // second argument.
        let after = |word: &str| -> Vec<u32> {
            [format!("; {word} "), format!("{{ {word} ")]
                .iter()
                .flat_map(|command| script.split(command.as_str()).skip(1))
                .filter_map(|rest| rest.split_whitespace().nth(usize::from(word == "attack")))
                .filter_map(|seconds| seconds.parse().ok())
                .collect()
        };
        let runs = after("attack");
        assert!(!runs.is_empty(), "{} attacks", claim.id);
        let waited: u32 = [after("within"), after("timeout")].concat().iter().sum();
        for runtime in runs {
            assert!(
                runtime >= waited + 10,
                "{}: its attackers run {runtime} seconds, and it waits {waited} at the longest",
                claim.id
            );
        }
    }
}

/// The script of the claim `id` of `claims`.
fn script_in<'a>(claims: &'a [Expectation], id: &str) -> &'a str {
    let claim = claims
        .iter()
        .find(|claim| claim.id == id)
        .unwrap_or_else(|| panic!("{id} claimed"));
    let (Check::CommandSucceeds { argv } | Check::Attack { argv }) = &claim.check else {
        panic!("{:?}", claim.check);
    };
    argv.last().expect("a script")
}

#[test]
fn the_thread_bomb_spreads_its_threads_over_processes_the_mappings_allow() {
    // The QEMU run of 2026-12-21: one process holding threads ran out of
    // mappings (`vm.max_map_count`, four for each thread) at about 16,000,
    // and ended, before the workload's bound of tasks refused any. The
    // attacker's own script, run with the kernel's numbers stood in for and
    // a holder that records what it was asked to hold.
    let claims = layered("");
    let script = script_in(&claims, "exhaustion:thread_bomb");
    let attacker = script
        .split("attack 1 ")
        .nth(1)
        .and_then(|rest| rest.split_once(" '"))
        .and_then(|(_, rest)| rest.split_once("';"))
        .map(|(attacker, _)| attacker)
        .expect("the attacker's script");
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let recorded = at.join("held");
    let holder = at.join("atomos-testd");
    atomos_testkit::executable::write(
        &holder,
        format!("#!/bin/sh\necho \"$*\" >> {}\n", recorded.display()),
        0o755,
    );
    for (threads, pids, maps, expected) in [
        // A machine of 4 GiB: 31,000 threads at most, nine tenths held by
        // processes of an eighth of 65,530 mappings each, the last the rest.
        (
            31_000_u64,
            4_194_304_u64,
            65_530_u64,
            vec![8_191_u64, 8_191, 8_191, 3_327],
        ),
        // Fewer numbers to give than threads: the lesser is the most.
        (31_000, 10_000, 65_530, vec![8_191, 809]),
        // Few enough for one.
        (5_000, 4_194_304, 65_530, vec![4_500]),
    ] {
        let _ = std::fs::remove_file(&recorded);
        let mut stood_in = attacker.replace(
            "/usr/lib/atomos/atomos-testd",
            &holder.display().to_string(),
        );
        for (file, value) in [
            ("/proc/sys/kernel/threads-max", threads),
            ("/proc/sys/kernel/pid_max", pids),
            ("/proc/sys/vm/max_map_count", maps),
        ] {
            let path = at.join(file.rsplit('/').next().expect("a name"));
            std::fs::write(&path, format!("{value}\n")).expect("the kernel's number");
            stood_in = stood_in.replace(file, &path.display().to_string());
        }
        let ran = atomos_testkit::run::command("bash")
            .args(["-c", &stood_in])
            .output()
            .expect("bash runs");
        assert!(
            ran.status.success(),
            "{}",
            String::from_utf8_lossy(&ran.stderr)
        );
        let mut held: Vec<u64> = std::fs::read_to_string(&recorded)
            .expect("asked to hold")
            .lines()
            .map(|line| {
                let words: Vec<&str> = line.split_whitespace().collect();
                // Held until the unit's time stops it: no time of its own.
                let [command, most] = words.as_slice() else {
                    panic!("{line}");
                };
                assert_eq!(*command, "hold-threads", "{line}");
                most.parse().expect("a number")
            })
            .collect();
        held.sort_unstable_by(|a, b| b.cmp(a));
        assert_eq!(held, expected, "{threads} {pids} {maps}");
    }
}

#[test]
fn the_pool_s_kept_rooms_are_found_where_the_kernel_mounted_them() {
    // The QEMU run of 2026-12-21: the journal's dataset, mounted by a unit
    // of atomos's, says `mountpoint=legacy`, which the claim wrote its probe
    // under as a path. The mount point is the kernel's to say.
    let claims = layered(POOLED);
    let script = script_in(&claims, "exhaustion:disk_fill");
    assert!(
        script.contains(
            "for kept in $(printf '%s\\n' data/atomos-journal $reserved | sort -u); do \
             at=$(findmnt -rn -S \"$kept\" -o TARGET | head -n 1); [ -n \"$at\" ] || continue;"
        ),
        "{script}"
    );
    assert!(!script.contains("value mountpoint"), "{script}");
}

/// Requirement: decision 0152's full pool, asked again while the machine
/// settles -- the claim finds its pool as it was before it, and a dataset
/// it cannot make is said with the room it found. Technique: the effect's
/// rehearsal of 2026-12-24 as a case: on gw01 the claim's fourth run made
/// its dataset two seconds after the third had destroyed one that filled
/// the pool, which ZFS was still freeing, and was refused "out of space".
/// Oracle: `zpool wait -t free`, which returns once the pool has freed what
/// destroyed datasets held, after every destroy and before the create.
#[test]
fn a_claim_asked_again_finds_its_pool_freed_of_the_attack_before() {
    let claims = layered(POOLED);
    let script = script_in(&claims, "exhaustion:disk_fill");
    assert!(
        script.contains(
            "zfs destroy -r data/atomos-attack >/dev/null 2>&1; zpool wait -t free data; zpool \
             sync data; zpool sync data; zfs create -o mountpoint=/run/atomos-attack"
        ),
        "{script}"
    );
    assert!(
        script.contains(
            "taken() { cleanup; zfs destroy -r data/atomos-attack >/dev/null 2>&1; rm -f \
             \"$journaled/.atomos-attack-journal\"; zpool wait -t free data; zpool sync data; \
             zpool sync data; }; trap taken EXIT; trap 'exit 124' TERM;"
        ),
        "{script}"
    );
    assert!(
        script.contains("$(zpool list -Hp -o name,size,allocated,free,freeing data)"),
        "{script}"
    );
}

#[test]
fn the_memory_attacks_broken_in_the_base_are_held_to_their_own_share() {
    // The breaking runs of 2026-12-21 and 2026-12-23: what does not
    // compress, written from the base with no bound, and four units of fork
    // bombs there, took the machine's memory whole, and the kernel's killer
    // took the base and the test's daemon with it. Broken, the attackers
    // still meet nothing of the workload's, and the machine lives through
    // it.
    for claim in layered("") {
        let Breaker::Commands { breaks, .. } = &claim.breaker else {
            continue;
        };
        let memory = [
            "exhaustion:memory_bomb",
            "exhaustion:memory_files",
            "exhaustion:fork_bomb",
        ]
        .contains(&claim.id.as_str());
        if memory {
            assert!(
                breaks.contains("Slice=base-agent.slice\n"),
                "{}: {breaks}",
                claim.id
            );
        }
        assert_eq!(
            breaks.contains("MemoryMax=10%\nMemorySwapMax=0\n"),
            memory,
            "{}: {breaks}",
            claim.id
        );
    }
}
