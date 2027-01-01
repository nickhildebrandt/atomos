// SPDX-License-Identifier: Apache-2.0

//! The workload's pressing, `layers:workload_unpressed` (decision 0152 §5
//! and §8): the workload is held unkilled for its memory outside an attack,
//! by what the last attack's cleanup recorded of its `memory.events`.

use atomos_config::expectations::Breaker;

use super::layers::{PRELUDE_ENDS, layered, script_in};

/// Verifies: REQ-BOOT-221. Requirement: `layers:workload_unpressed` is
/// broken by a unit of the workload whose start the kernel refuses for its
/// memory and mended by what that counted recorded; every attack's cleanup
/// records the workload's events, before it asks whether the attack's
/// units are gone (the self-review of 2026-12-27); the stand-in ends by
/// `SIGKILL`. Technique: the claim's words read back. Oracle: the
/// coordinator's ruling of 2026-12-27 and measurement on build19.
#[test]
fn the_workload_s_pressing_is_broken_by_a_refused_start_and_recorded_by_every_attack() {
    let claims = layered("");
    let claim = claims
        .iter()
        .find(|claim| claim.id == "layers:workload_unpressed")
        .expect("claimed");
    let Breaker::Commands { breaks, mends, .. } = &claim.breaker else {
        panic!("{:?}", claim.breaker);
    };
    // A unit of the workload whose start the kernel refuses for its
    // memory, which leaves nothing running; what it counted recorded as
    // the breaker is taken away, so that the claim holds again.
    assert_eq!(
        breaks,
        "! timeout 20 systemd-run --quiet --wait --collect --property=Slice=workload.slice \
         --property=CPUWeight=100 --unit=atomos-layers-pressing --property=MemoryMax=4096 true"
    );
    assert!(
        mends.starts_with("awk ")
            && mends.ends_with(
                " /sys/fs/cgroup/workload.slice/memory.events > /run/atomos-layers-pressed"
            ),
        "{mends}"
    );
    let script = script_in(&claims, "layers:workload_unpressed");
    let (prelude, _) = script
        .split_once(PRELUDE_ENDS)
        .expect("the prelude's words");
    // An attack's cleanup records the workload's events, and only an
    // attack's: its `attack` says it ran. It records them before it asks
    // whether the attack's units are gone, which ends it where they are not
    // (the self-review of 2026-12-27).
    assert!(prelude.contains("attack() { pressing=1; "), "{prelude}");
    assert!(
        prelude.contains(
            "[ -z \"${pressing:-}\" ] || pressed > /run/atomos-layers-pressed; gone || { "
        ),
        "{prelude}"
    );
    // The stand-in ends by `SIGKILL`: under a page's throttle a `SIGTERM`
    // stop took its whole timeout, a `SIGKILL` one 0.03 s (build19,
    // 2026-12-27), so that nothing a claim started counts on past it.
    assert!(
        prelude
            .contains("--unit=atomos-layers-upper --property=KillSignal=SIGKILL sleep infinity; }"),
        "{prelude}"
    );
}

/// Verifies: REQ-BOOT-221. Technique: partition -- no attack yet, an
/// attack's events recorded, each with the workload's events where they
/// were, its throttle and bound met, and it killed. Oracle: specification,
/// the claim's words and the coordinator's ruling of 2026-12-27.
#[test]
fn the_workload_is_held_unkilled_outside_an_attack_by_what_the_last_one_left() {
    let claims = layered("");
    let script = script_in(&claims, "layers:workload_unpressed");
    let (prelude, own) = script
        .split_once(PRELUDE_ENDS)
        .expect("the prelude's words");
    let events = |[high, max, oom, killed]: [u32; 4]| {
        format!("low 0\nhigh {high}\nmax {max}\noom {oom}\noom_kill {killed}\noom_group_kill 0\n")
    };
    let recorded = "high 3, max 1, oom 1, oom_kill 1, ";
    for (was, now, holds, said) in [
        (None, [0, 0, 0, 0], true, ""),
        // Its throttle and its bound met: said with their figures.
        (
            None,
            [3, 0, 0, 0],
            true,
            "said and not judged: high 3 more, ",
        ),
        (
            None,
            [0, 1, 0, 0],
            true,
            "said and not judged: max 1 more, ",
        ),
        (
            Some(recorded),
            [5, 2, 1, 1],
            true,
            "said and not judged: high 2 more, max 1 more, ",
        ),
        // Killed for its memory: a fault.
        (
            None,
            [0, 0, 1, 0],
            false,
            "outside an attack: its memory.events says ",
        ),
        (None, [0, 0, 0, 1], false, "oom_kill 1 more, "),
        (Some(recorded), [3, 1, 2, 1], false, ": oom 1 more, "),
        // The slice stopped and made again since: its events count anew.
        (Some(recorded), [0, 0, 0, 0], true, ""),
    ] {
        let at = tempfile::tempdir().expect("a directory");
        let work = at.path().join("workload.slice");
        std::fs::create_dir(&work).expect("made");
        std::fs::write(work.join("memory.events"), events(now)).expect("written");
        let record = at.path().join("pressed");
        if let Some(was) = was {
            std::fs::write(&record, was).expect("written");
        }
        // The machine's groups and its record where the test keeps them,
        // systemd stood in for, and the journal's notes on the error stream.
        let words = format!(
            "{prelude}noted() {{ echo \"$*\" >&2; }}; cleanup() {{ :; }}; stand_in() {{ :; }}; \
             {own}"
        )
        .replace("/sys/fs/cgroup/workload.slice", &work.display().to_string())
        .replace("/run/atomos-layers-pressed", &record.display().to_string());
        let ran = atomos_testkit::run::command("bash")
            .args(["-c", &words])
            .output()
            .expect("bash runs");
        let printed = String::from_utf8_lossy(&ran.stdout).into_owned();
        let noted = String::from_utf8_lossy(&ran.stderr).into_owned();
        assert_eq!(
            ran.status.success(),
            holds,
            "{was:?}, {now:?}: {printed}{noted}"
        );
        if holds {
            assert!(noted.contains(said), "{was:?}, {now:?}: {noted}");
        } else {
            assert!(
                printed.starts_with("the workload was killed for its memory outside an attack")
                    && printed.contains(said),
                "{was:?}, {now:?}: {printed}"
            );
        }
    }
}
