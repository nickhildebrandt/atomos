// SPDX-License-Identifier: Apache-2.0

//! The kill order's claim, `layers:killed_in_order` (decision 0152): the
//! kernel kills the workload's processes first and the base's last, each by
//! its weight, and the claim's breaker gives back the weight it took.

use atomos_config::expectations::Breaker;

use super::layers::{PRELUDE_ENDS, layered, script_in};

/// Verifies: REQ-BOOT-223. Requirement: `layers:killed_in_order` is broken
/// by a process of the base's made the heaviest there is and mended by its
/// own weight given back -- sshd's listener's -1000 too (the self-review of
/// 2026-12-27). Technique: the breaker and its mend run on a process at
/// -1000. Oracle: proc(5)'s `oom_score_adj`.
#[test]
fn the_kill_order_s_breaker_gives_back_the_weight_it_took() {
    let claims = layered("");
    let claim = claims
        .iter()
        .find(|claim| claim.id == "layers:killed_in_order")
        .expect("claimed");
    let Breaker::Commands { breaks, mends, .. } = &claim.breaker else {
        panic!("{:?}", claim.breaker);
    };
    let at = tempfile::tempdir().expect("a directory");
    let proc = at.path().join("proc");
    // sshd's listener, at its own -1000, and the claims' own sentinel,
    // which is none of the base's services and is never the one made heavy.
    for (group, pid, weight) in [
        ("base-agent.slice/sshd.service", "21", "-1000\n"),
        (
            "base-agent.slice/atomos-layers-sentinel.service",
            "22",
            "0\n",
        ),
    ] {
        let group = at.path().join("base.slice").join(group);
        std::fs::create_dir_all(&group).expect("made");
        std::fs::write(group.join("cgroup.procs"), format!("{pid}\n")).expect("written");
        std::fs::create_dir_all(proc.join(pid)).expect("made");
        std::fs::write(proc.join(pid).join("oom_score_adj"), weight).expect("written");
    }
    let weight = |pid: &str| {
        std::fs::read_to_string(proc.join(pid).join("oom_score_adj")).expect("its weight")
    };
    let weighed = at.path().join("weighed");
    let run = |words: &str| {
        let words = words
            .replace(
                "/sys/fs/cgroup/base.slice",
                &at.path().join("base.slice").display().to_string(),
            )
            .replace("/run/atomos-layers-weighed", &weighed.display().to_string())
            .replace("\"/proc/$pid/", &format!("\"{}/$pid/", proc.display()));
        let ran = atomos_testkit::run::command("bash")
            .args(["-c", &words])
            .output()
            .expect("bash runs");
        assert!(ran.status.success(), "{words}: {ran:?}");
    };
    run(breaks);
    assert_eq!(
        (weight("21"), weight("22")),
        ("1000\n".to_owned(), "0\n".to_owned())
    );
    // A child the listener forks meanwhile inherits the weight.
    std::fs::write(
        at.path()
            .join("base.slice/base-agent.slice/sshd.service/cgroup.procs"),
        "21\n23\n",
    )
    .expect("written");
    std::fs::create_dir_all(proc.join("23")).expect("made");
    std::fs::write(proc.join("23").join("oom_score_adj"), "1000\n").expect("written");
    run(mends);
    assert_eq!(
        [weight("21"), weight("22"), weight("23")],
        ["-1000\n", "0\n", "-1000\n"]
    );
    assert!(!weighed.exists());
}

/// The machine [`asked_the_kernel`] asks, under `at`: the base's three
/// processes of `weights` beside the claims' sentinel, the cluster's agent
/// in the workload at `agent` beside a pod at -997, and the stand-in where
/// `running`; each process with its weight and its name. Its base's,
/// workload's and processes' directories.
fn made_machine(
    at: &std::path::Path,
    weights: [&str; 3],
    agent: &str,
    running: bool,
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let (base, work, procs) = (
        at.join("base.slice"),
        at.join("workload.slice"),
        at.join("proc"),
    );
    for (group, pids) in [
        ("base-agent.slice/sshd.service", "11\n"),
        ("base-network.slice/unbound.service", "12\n13\n"),
        // The claims' own units are none of the base's services.
        ("base-agent.slice/atomos-layers-sentinel.service", "14\n"),
    ] {
        std::fs::create_dir_all(base.join(group)).expect("made");
        std::fs::write(base.join(group).join("cgroup.procs"), pids).expect("written");
    }
    for (group, pids) in [
        ("k3s.service", "31\n"),
        ("kubepods.slice/kubepods-pod1.slice/cri-1.scope", "32\n"),
    ] {
        std::fs::create_dir_all(work.join(group)).expect("made");
        std::fs::write(work.join(group).join("cgroup.procs"), pids).expect("written");
    }
    let stand_in = running.then_some(("41", "1000"));
    for (pid, weight) in ["11", "12", "13"]
        .into_iter()
        .zip(weights)
        .chain([("14", "0"), ("31", agent), ("32", "-997")])
        .chain(stand_in)
    {
        std::fs::create_dir_all(procs.join(pid)).expect("made");
        std::fs::write(procs.join(pid).join("oom_score_adj"), weight).expect("written");
        let name = match pid {
            "11" => "sshd",
            "12" | "13" => "unbound",
            "31" => "k3s-server",
            "32" => "pause",
            _ => "sleep",
        };
        std::fs::write(procs.join(pid).join("comm"), format!("{name}\n")).expect("written");
    }
    (base, work, procs)
}

/// The claim `layers:killed_in_order`'s own words, `prelude` and `own`, run
/// on a machine the test makes: the base's three processes of `weights`,
/// the cluster's agent in the workload at `agent` beside a pod at -997, the
/// stand-in running where `running`, and the kernel's pick answered where
/// `struck` is -- the workload's and the base's `oom_kill` and the process
/// its line names. Whether it held, what it printed and what it noted.
fn asked_the_kernel(
    (prelude, own): (&str, &str),
    weights: [&str; 3],
    agent: &str,
    running: bool,
    struck: Option<(u32, u32, &str)>,
) -> (bool, String, String) {
    let at = tempfile::tempdir().expect("a directory");
    let (base, work, procs) = made_machine(at.path(), weights, agent, running);
    for group in [&base, &work] {
        std::fs::write(group.join("memory.events"), "oom 0\noom_kill 0\n").expect("written");
    }
    // The kernel's lines of this boot, an earlier kill of a process whose
    // number the stand-in has again among them, and the journal's place a
    // count of its lines: only a line after the place names the pick.
    let kernel = at.path().join("kernel");
    std::fs::write(
        &kernel,
        "Out of memory: Killed process 41 (bash) total-vm:9000kB\n",
    )
    .expect("written");
    // The kernel's trigger: what the claim writes to it kept, and the
    // kernel's pick answered before the write returns, as the kernel
    // answers it -- the base's count, the workload's and the kernel's line
    // of it, in that order -- so that nothing waits on the test.
    let trigger = at.path().join("sysrq-trigger");
    let answer = struck.map_or_else(String::new, |(work_killed, base_killed, killed)| {
        format!(
            "printf 'oom 0\\noom_kill {base_killed}\\n' > {base}/memory.events; printf 'oom \
             0\\noom_kill {work_killed}\\n' > {work}/memory.events; printf 'sysrq: Manual OOM \
             execution\\nOut of memory: Killed process {killed} (sleep) total-vm:5432kB\\n' >> \
             {kernel}; ",
            base = base.display(),
            work = work.display(),
            kernel = kernel.display()
        )
    });
    let words = format!(
        "{prelude}noted() {{ echo \"$*\" >&2; }}; cleanup() {{ :; }}; systemd-run() {{ :; }}; \
         systemctl() {{ echo {main}; }}; kernel_says() {{ if [ \"$1\" = journal-cursor ]; then \
         wc -l < {kernel}; return; fi; local after=0 word; for word in \"$@\"; do case \"$word\" \
         in --after-cursor=*) after=${{word#*=}};; esac; done; tail -n +$((after + 1)) {kernel}; \
         }}; picked() {{ cat > {trigger}; {answer}}}; {own}",
        main = if running { "41" } else { "0" },
        kernel = kernel.display(),
        trigger = trigger.display()
    )
    .replace("/usr/lib/atomos/atomos-testd", "kernel_says")
    .replace("timeout --foreground 20 systemd-run", "systemd-run")
    .replace("within 10 ", "within 1 ")
    .replace("within 5 ", "within 1 ")
    .replace("echo f > /proc/sysrq-trigger", "echo f | picked")
    .replace("/sys/fs/cgroup/base.slice", &base.display().to_string())
    .replace("/sys/fs/cgroup/workload.slice", &work.display().to_string())
    .replace("\"/proc/$pid/", &format!("\"{}/$pid/", procs.display()));
    // Never the machine's own kernel asked.
    assert!(!words.contains("/proc/sysrq-trigger"), "{words}");
    let ran = atomos_testkit::run::command("bash")
        .args(["-c", &words])
        .output()
        .expect("bash runs");
    // The kernel asked once the claim got as far, and only then.
    assert_eq!(
        std::fs::read_to_string(&trigger).ok(),
        struck.map(|_| "f\n".to_owned()),
        "{words}"
    );
    (
        ran.status.success(),
        String::from_utf8_lossy(&ran.stdout).into_owned(),
        String::from_utf8_lossy(&ran.stderr).into_owned(),
    )
}

/// Verifies: REQ-BOOT-223. Technique: partition -- the base's processes all
/// light or one of them heavier; the workload's all heavier or its cluster
/// agent tied with the base; the stand-in running or not; and the kernel's
/// pick taking the stand-in, another process, or the base's too, or its
/// count missing. Oracle: specification and the coordinator's conditions of
/// 2026-12-27, the claim's words, the kernel's `Killed process` line and its
/// `oom_kill` counters as cgroup v2 documents them.
#[test]
fn the_kernel_kills_the_workload_s_first_and_the_base_s_last() {
    let claims = layered("");
    let script = script_in(&claims, "layers:killed_in_order");
    // The stand-in carries the most weight, so that the kernel's pick takes
    // it and no process the machine runs, from before `systemd-run` returns;
    // what the workload counted is recorded from its start on, and not
    // where the claim ends before it.
    assert!(
        script.contains(
            "pressing=1; timeout --foreground 20 systemd-run --quiet --collect \
             --property=Slice=workload.slice --property=CPUWeight=100 \
             --unit=atomos-layers-weighed --property=Type=exec --property=OOMScoreAdjust=1000 \
             --property=KillSignal=SIGKILL sleep infinity"
        ),
        "{script}"
    );
    assert_eq!(script.matches("pressing=1").count(), 2, "{script}");
    let (prelude, own) = script
        .split_once(PRELUDE_ENDS)
        .expect("the prelude's words");
    // (the base's processes' weights, the cluster agent's in the workload,
    // whether the stand-in runs, what the kernel's pick kills of the
    // workload's and the base's and whom its line names, whether it holds,
    // what it says)
    for (weights, agent, running, struck, holds, said) in [
        (
            ["-1000", "-999", "-999"],
            "500",
            true,
            Some((1, 0, "41")),
            true,
            "took the workload's stand-in, process 41, and nothing of the base's",
        ),
        // ... saying what each process of the workload's weighs, by its name.
        (
            ["-1000", "-999", "-999"],
            "-998",
            true,
            Some((1, 0, "41")),
            true,
            "-997 pause: 1, the first in ",
        ),
        // A process of the base's heavier than the base's weight.
        (
            ["-1000", "-999", "0"],
            "500",
            true,
            None,
            false,
            "13 (unbound) of ",
        ),
        // A process of the workload's as light as the base's: a tie.
        (
            ["-1000", "-999", "-999"],
            "-999",
            true,
            None,
            false,
            "do not all weigh more than the base's -999 to the kernel's killer: 31 (k3s-server) \
             of ",
        ),
        // ... saying what every process of the workload's weighs.
        (
            ["-1000", "-999", "-999"],
            "-999",
            true,
            None,
            false,
            "-999 k3s-server: 1, the first in ",
        ),
        // The stand-in not there to be taken.
        (
            ["-1000", "-999", "-999"],
            "500",
            false,
            None,
            false,
            "was not running at the weight 1000 when the kernel was to be asked: its process '0'",
        ),
        // The kernel's line since it was asked names another process than
        // the stand-in, whose number an earlier line has.
        (
            ["-1000", "-999", "-999"],
            "500",
            true,
            Some((1, 0, "31")),
            false,
            "did not take the workload's stand-in, process 41, within 1 s: the workload's \
             oom_kill 1 from 0, the base's 0 from 0; the kernel's last word since it was asked: \
             Out of memory: Killed process 31 (sleep)",
        ),
        // The stand-in named, the workload's count not grown.
        (
            ["-1000", "-999", "-999"],
            "500",
            true,
            Some((0, 0, "41")),
            false,
            "the workload's oom_kill did not count it",
        ),
        // The base's count grown beside the stand-in's.
        (
            ["-999", "-999", "-999"],
            "500",
            true,
            Some((1, 1, "41")),
            false,
            "a process of the base's",
        ),
    ] {
        let (held, printed, noted) =
            asked_the_kernel((prelude, own), weights, agent, running, struck);
        assert_eq!(held, holds, "{said}: {printed}{noted}");
        assert!(
            if holds { &noted } else { &printed }.contains(said),
            "{said}: {printed}{noted}"
        );
    }
}
