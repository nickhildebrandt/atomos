// SPDX-License-Identifier: Apache-2.0

//! The tasks of a cluster member's pods (`pods-tasks` on a claim's line,
//! docs/boot/testd.md): the division decision 0152 as amended 2026-12-31
//! makes of the workload's bound of tasks, as the kubelet says its
//! configuration and the kernel holds the groups' bounds.
//!
//! Asked in three readings and judged here, never by a shell's words
//! (D-20261227-1526-3, D-20261223-0745): the node's readiness by its
//! condition, waited on as `kubectl wait` watches it and never polled; the
//! kubelet's configuration (`configz`) through the API server, read as
//! JSON; and the `pids.max` and `memory.max` of the pods' group and of the
//! workload's slice it lies in. A node that is not ready, or a kubelet that
//! does not answer yet, fails, and the daemon asks again as it asks every
//! claim -- while the machine settles, and while a breaker's k3s starts
//! again -- with no wait of this reader's own.

use std::path::Path;
use std::time::Duration;

use atomos_json::Value;
use atomos_syscall_process::control_group::{self, Group};

use crate::answer::{Answer, output_within};
use crate::attacks::KUBECONFIG;

/// The kind of the claim it answers.
pub(crate) const KIND: &str = "pods-tasks";

/// k3s's program, whose `kubectl` asks the API server.
const K3S: &str = "/usr/bin/k3s";

/// Where the machine's control groups are, cgroup v2's one tree.
const GROUPS: &str = "/sys/fs/cgroup";

/// How long the node is waited for to say it is ready: two minutes, as
/// k3s may be starting again.
const READY_WITHIN: Duration = Duration::from_secs(120);

/// The API server's time for one request, as `kubectl` is told it.
const REQUEST_TIMEOUT: &str = "--request-timeout=30s";

/// How long one request is given here: its own time and a few seconds for
/// `kubectl` to start and end.
const ASKED_WITHIN: Duration = Duration::from_secs(40);

/// `pods-tasks` asked with `fields`: none where they are not a member, a
/// group and the division's six figures.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    match (kind, fields) {
        (KIND, [member, group, figures @ ..]) => {
            let [
                pod_parts,
                k3s_parts,
                k3s_alone,
                k3s_per_pod,
                most_pods,
                task_bytes,
            ] = figures
            else {
                return None;
            };
            Some(
                match divided([
                    pod_parts,
                    k3s_parts,
                    k3s_alone,
                    k3s_per_pod,
                    most_pods,
                    task_bytes,
                ]) {
                    Ok(division) => asked(member, group, &division, Path::new(GROUPS)),
                    Err(why) => Answer::Failed(why),
                },
            )
        }
        _ => None,
    }
}

/// The division a claim carries, decision 0152's as amended 2026-12-31.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Division {
    /// The parts of the pods' group one pod is bounded at.
    pod_parts: u64,
    /// The parts of the workload's bound k3s keeps at the least.
    k3s_parts: u64,
    /// The tasks k3s holds alone, with no pod.
    k3s_alone: u64,
    /// The tasks k3s holds for each pod it runs.
    k3s_per_pod: u64,
    /// The most pods the kubelet runs.
    most_pods: u64,
    /// The bytes of memory a task takes.
    task_bytes: u64,
}

/// The division `figures` say, in the claim's order; or why they are none:
/// a figure no number, or a part, a pod's share or a task's bytes nought,
/// which nothing is divided by.
fn divided(figures: [&&str; 6]) -> Result<Division, String> {
    let mut numbers = [0_u64; 6];
    for (number, figure) in numbers.iter_mut().zip(figures) {
        *number = figure
            .parse()
            .map_err(|_| format!("`{figure}` is no number of the pods' division"))?;
    }
    let [
        pod_parts,
        k3s_parts,
        k3s_alone,
        k3s_per_pod,
        most_pods,
        task_bytes,
    ] = numbers;
    if [pod_parts, k3s_parts, k3s_per_pod, task_bytes].contains(&0) {
        return Err(format!(
            "the pods' division {numbers:?} divides by nought: a part, a pod's share or a \
             task's bytes"
        ));
    }
    Ok(Division {
        pod_parts,
        k3s_parts,
        k3s_alone,
        k3s_per_pod,
        most_pods,
        task_bytes,
    })
}

/// What the kubelet says of its configuration (`configz`): the tasks it
/// keeps for k3s (`kubeReserved`'s `pid`), a pod's bound (`podPidsLimit`,
/// `-1` for none) and the most pods it runs (`maxPods`), each none where
/// it does not say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Configured {
    /// `kubeReserved`'s `pid`.
    reserved: Option<u64>,
    /// `podPidsLimit`.
    pod: Option<i64>,
    /// `maxPods`.
    most: Option<u64>,
}

/// What the kernel holds of the groups: the pods' group's `pids.max` and
/// `memory.max`, and the workload's slice's `pids.max`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Bounds {
    /// The pods' group's tasks.
    pods: u64,
    /// The workload's tasks, the pods' group's and k3s's together.
    workload: u64,
    /// The pods' group's bytes of memory.
    memory: u64,
}

/// The claim asked of the machine: `member`'s node ready, its kubelet's
/// configuration and the bounds of `group` and of its first part below
/// `groups`, judged by `division`.
fn asked(member: &str, group: &str, division: &Division, groups: &Path) -> Answer {
    if member.is_empty()
        || !member
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
    {
        return Answer::Failed(format!("`{member}` is no node's name"));
    }
    let node = format!("node/{member}");
    let within = format!("--timeout={}s", READY_WITHIN.as_secs());
    let waited = [
        K3S,
        "kubectl",
        KUBECONFIG,
        "wait",
        "--for=condition=Ready",
        &node,
        &within,
    ];
    match output_within(&waited, READY_WITHIN + ASKED_WITHIN) {
        Ok(ran) if ran.worked => {}
        Ok(ran) => {
            return Answer::Failed(format!(
                "the node {member} is not ready by its condition: {}",
                ran.said.trim()
            ));
        }
        Err(why) => {
            return Answer::Failed(format!(
                "the node {member} is not ready by its condition: {why}"
            ));
        }
    }
    let path = format!("/api/v1/nodes/{member}/proxy/configz");
    let configz = [
        K3S,
        "kubectl",
        KUBECONFIG,
        REQUEST_TIMEOUT,
        "get",
        "--raw",
        &path,
    ];
    let said = match output_within(&configz, ASKED_WITHIN) {
        Ok(ran) if ran.worked => ran.printed,
        Ok(ran) => {
            return Answer::Failed(format!(
                "the kubelet did not say its configuration: {}",
                ran.said.trim()
            ));
        }
        Err(why) => {
            return Answer::Failed(format!("the kubelet did not say its configuration: {why}"));
        }
    };
    let configured = match configured(&said) {
        Ok(configured) => configured,
        Err(why) => return Answer::Failed(why),
    };
    match bounds(groups, group) {
        Ok(bounds) => judged(&bounds, &configured, division),
        Err(why) => Answer::Failed(why),
    }
}

/// What `said`, the kubelet's `configz`, says -- or why it is no
/// configuration of a kubelet's.
fn configured(said: &str) -> Result<Configured, String> {
    let document = atomos_json::from_str::<Value>(said).map_err(|error| {
        format!(
            "the kubelet's configuration is no JSON ({}): {said}",
            atomos_error::said(&error)
        )
    })?;
    let Some(config) = document.get("kubeletconfig") else {
        return Err(format!("the kubelet said no `kubeletconfig`: {said}"));
    };
    // `kubeReserved` is a map of strings, quantities as Kubernetes writes
    // them; a count of tasks is a plain number among them.
    let reserved = config
        .pointer("/kubeReserved/pid")
        .and_then(Value::as_str)
        .map(|pid| {
            pid.parse::<u64>()
                .map_err(|_| format!("the kubelet keeps `{pid}` tasks for k3s, no number"))
        })
        .transpose()?;
    Ok(Configured {
        reserved,
        pod: config.get("podPidsLimit").and_then(Value::as_i64),
        most: config.get("maxPods").and_then(Value::as_u64),
    })
}

/// The bounds of `group` and of the workload's slice, its first part,
/// below `groups` -- or why one was not read, or is no number: a group
/// the kernel leaves unbounded (`max`) holds no division.
fn bounds(groups: &Path, group: &str) -> Result<Bounds, String> {
    let named = !group.is_empty()
        && !group.starts_with('/')
        && group
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..");
    if !named {
        return Err(format!(
            "`{group}` is no group below the control groups' root"
        ));
    }
    let workload = group.split('/').next().unwrap_or(group);
    // Each bound as the one reader of a group's files reads it.
    let bound = |at: &str,
                 file: &str,
                 read: fn(&Group) -> Result<Option<u64>, control_group::Error>|
     -> Result<u64, String> {
        match read(&Group::at(groups.join(at))) {
            Ok(Some(bound)) => Ok(bound),
            Ok(None) => Err(format!(
                "{} says `max`: the group is not bounded",
                groups.join(at).join(file).display()
            )),
            Err(error) => Err(atomos_error::said(&error)),
        }
    };
    Ok(Bounds {
        pods: bound(group, "pids.max", Group::pids_bound)?,
        workload: bound(workload, "pids.max", Group::pids_bound)?,
        memory: bound(group, "memory.max", Group::memory_bound)?,
    })
}

/// The kubelet's configuration and the kernel's bounds held to the
/// division: measured where each agrees, failed with the first that does
/// not.
fn judged(bounds: &Bounds, configured: &Configured, division: &Division) -> Answer {
    let Bounds {
        pods,
        workload,
        memory,
    } = *bounds;
    let Division {
        pod_parts,
        k3s_parts,
        k3s_alone,
        k3s_per_pod,
        most_pods,
        task_bytes,
    } = *division;
    let own = (workload / k3s_parts).max(1);
    let Some(k3s) = configured.reserved else {
        return Answer::Failed(
            "the kubelet keeps no tasks for k3s: its configuration has no `kubeReserved` `pid`"
                .to_owned(),
        );
    };
    if k3s < own {
        return Answer::Failed(format!(
            "the kubelet keeps {k3s} tasks for k3s, fewer than its own {own}, one part in \
             {k3s_parts} of the workload's {workload}"
        ));
    }
    if pods.checked_add(k3s) != Some(workload) {
        return Answer::Failed(format!(
            "the pods' group holds {pods} tasks and the kubelet keeps {k3s} beside it, not the \
             workload's {workload} together"
        ));
    }
    let held = memory / task_bytes;
    // One more allowed: the kubelet lays the memory's bound in whole pages.
    if pods > held.saturating_add(1) {
        return Answer::Failed(format!(
            "the pods' group holds {pods} tasks, more than its memory of {memory} bytes holds at \
             {task_bytes} bytes a task, {held}"
        ));
    }
    if k3s != own && pods.saturating_add(1) < held {
        return Answer::Failed(format!(
            "the kubelet keeps {k3s} tasks beside the pods, more than k3s's own {own}, though the \
             pods' memory holds {held} tasks and their group {pods}"
        ));
    }
    let wanted = (pods / pod_parts).max(1);
    if configured.pod != i64::try_from(wanted).ok() {
        let bound = configured
            .pod
            .map_or_else(|| "nothing".to_owned(), |pod| pod.to_string());
        return Answer::Failed(format!(
            "the kubelet bounds a pod at {bound} tasks, not {wanted}, one part in {pod_parts} of \
             the pods' {pods}"
        ));
    }
    let carried = own
        .checked_sub(k3s_alone)
        .map_or(0, |beside| beside / k3s_per_pod)
        .min(most_pods);
    if configured.most != Some(carried) {
        let most = configured
            .most
            .map_or_else(|| "any number of".to_owned(), |most| most.to_string());
        return Answer::Failed(format!(
            "the kubelet runs {most} pods, not {carried}, what k3s's {own} tasks carry beside its \
             own {k3s_alone} at {k3s_per_pod} a pod, {most_pods} at the most"
        ));
    }
    Answer::Measured(format!(
        "the workload's {workload} tasks: the pods' group's {pods} and the {k3s} the kubelet keeps \
         for k3s, its own {own}; a pod bounded at {wanted}; {carried} pods at the most"
    ))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Bounds, Configured, Division, bounds, configured, divided, judged};
    use crate::answer::Answer;

    /// The division on every member: a pod at a quarter of the pods'
    /// group, k3s at an eighth of the workload, 27 tasks alone and 13 a
    /// pod, 110 pods at the most, 560 KiB a task.
    const DIVISION: Division = Division {
        pod_parts: 4,
        k3s_parts: 8,
        k3s_alone: 27,
        k3s_per_pod: 13,
        most_pods: 110,
        task_bytes: 573_440,
    };

    /// A member whose workload holds 4800 tasks: k3s keeps its eighth,
    /// 600, the pods 4200, their memory holds more, a pod is bounded at
    /// 1050 and k3s's 600 carry 44 pods beside its own 27.
    const BOUNDS: Bounds = Bounds {
        pods: 4200,
        workload: 4800,
        memory: 4200 * 573_440 * 2,
    };

    /// What that member's kubelet says.
    const CONFIGURED: Configured = Configured {
        reserved: Some(600),
        pod: Some(1050),
        most: Some(44),
    };

    fn failed(answer: &Answer) -> &str {
        match answer {
            Answer::Failed(why) => why,
            other => panic!("not failed: {other:?}"),
        }
    }

    /// Technique: the claim's own figures, decision 0152 as amended
    /// 2026-12-31. Oracle: the division worked by hand.
    #[test]
    fn a_member_divided_as_the_decision_says_is_measured() {
        let answer = judged(&BOUNDS, &CONFIGURED, &DIVISION);
        assert!(
            matches!(&answer, Answer::Measured(said)
                if said.contains("4800") && said.contains("1050") && said.contains("44 pods")),
            "{answer:?}"
        );
    }

    /// Technique: partition, each comparison broken alone. Oracle: the
    /// division worked by hand.
    #[test]
    fn each_part_of_the_division_that_disagrees_fails_by_its_own_words() {
        for (configured, bounds, words) in [
            (
                Configured {
                    reserved: None,
                    ..CONFIGURED
                },
                BOUNDS,
                "keeps no tasks for k3s",
            ),
            (
                Configured {
                    reserved: Some(599),
                    ..CONFIGURED
                },
                BOUNDS,
                "fewer than its own 600",
            ),
            (
                CONFIGURED,
                Bounds {
                    pods: 4100,
                    ..BOUNDS
                },
                "not the workload's 4800 together",
            ),
            (
                CONFIGURED,
                Bounds {
                    memory: 4000 * 573_440,
                    ..BOUNDS
                },
                "more than its memory",
            ),
            (
                Configured {
                    reserved: Some(700),
                    ..CONFIGURED
                },
                Bounds {
                    pods: 4100,
                    ..BOUNDS
                },
                "more than k3s's own 600",
            ),
            // The breaker's kubelet: no bound of a pod's at all.
            (
                Configured {
                    pod: Some(-1),
                    ..CONFIGURED
                },
                BOUNDS,
                "bounds a pod at -1 tasks, not 1050",
            ),
            (
                Configured {
                    most: Some(110),
                    ..CONFIGURED
                },
                BOUNDS,
                "runs 110 pods, not 44",
            ),
        ] {
            let answer = judged(&bounds, &configured, &DIVISION);
            assert!(failed(&answer).contains(words), "{words}: {answer:?}");
        }
    }

    /// Technique: boundary -- k3s's eighth below what it holds alone
    /// carries no pod, and above 110 pods' worth carries 110. Oracle: the
    /// division worked by hand.
    #[test]
    fn k3s_s_share_carries_no_pod_below_its_own_and_no_more_than_the_most() {
        let small = Bounds {
            pods: 160,
            workload: 184,
            memory: 160 * 573_440,
        };
        let answer = judged(
            &small,
            &Configured {
                reserved: Some(24),
                pod: Some(40),
                most: Some(0),
            },
            &DIVISION,
        );
        assert!(matches!(answer, Answer::Measured(_)), "{answer:?}");
        let large = Bounds {
            pods: 1_400_000,
            workload: 1_600_000,
            memory: 1_400_000 * 573_440,
        };
        let answer = judged(
            &large,
            &Configured {
                reserved: Some(200_000),
                pod: Some(350_000),
                most: Some(110),
            },
            &DIVISION,
        );
        assert!(matches!(answer, Answer::Measured(_)), "{answer:?}");
    }

    /// Technique: syntax, as the kubelet writes its `configz`. Oracle:
    /// Kubernetes' `KubeletConfiguration`, `kubeReserved` a map of strings.
    #[test]
    fn the_kubelet_s_configuration_is_read_as_json() {
        let said = r#"{"kubeletconfig":{"maxPods":44,"podPidsLimit":1050,
            "kubeReserved":{"pid":"600"},"enableServer":true}}"#;
        assert_eq!(configured(said), Ok(CONFIGURED));
        assert_eq!(
            configured(r#"{"kubeletconfig":{"podPidsLimit":-1}}"#),
            Ok(Configured {
                reserved: None,
                pod: Some(-1),
                most: None,
            })
        );
        for unread in [
            "Error from server (ServiceUnavailable)",
            r#"{"kind":"Status"}"#,
            r#"{"kubeletconfig":{"kubeReserved":{"pid":"many"}}}"#,
        ] {
            assert!(configured(unread).is_err(), "{unread}");
        }
    }

    /// Technique: partition of the figures. Oracle: the claim's line,
    /// docs/boot/testd.md.
    #[test]
    fn the_division_is_six_numbers_and_divides_by_none_nought() {
        assert_eq!(
            divided([&"4", &"8", &"27", &"13", &"110", &"573440"]),
            Ok(DIVISION)
        );
        for figures in [
            [&"4", &"8", &"27", &"13", &"110", &"many"],
            [&"0", &"8", &"27", &"13", &"110", &"573440"],
            [&"4", &"8", &"27", &"13", &"110", &"0"],
        ] {
            assert!(divided(figures).is_err(), "{figures:?}");
        }
    }

    /// Technique: partition -- a group bounded, one left at `max`, and a
    /// name that climbs. Oracle: cgroup v2's files, `pids.max` and
    /// `memory.max`.
    #[test]
    fn the_groups_bounds_are_read_and_an_unbounded_one_holds_no_division() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let lay = |group: &str, file: &str, value: &str| {
            let place = root.join(group);
            std::fs::create_dir_all(&place).expect("a group");
            std::fs::write(place.join(file), value).expect("its bound");
        };
        lay("workload.slice", "pids.max", "4800\n");
        lay("workload.slice/k3s.service/kubepods", "pids.max", "4200\n");
        lay(
            "workload.slice/k3s.service/kubepods",
            "memory.max",
            "4816896000\n",
        );
        assert_eq!(
            bounds(root, "workload.slice/k3s.service/kubepods"),
            Ok(Bounds {
                pods: 4200,
                workload: 4800,
                memory: 4_816_896_000,
            })
        );
        lay("workload.slice/k3s.service/kubepods", "pids.max", "max\n");
        assert!(
            bounds(root, "workload.slice/k3s.service/kubepods")
                .is_err_and(|why| why.contains("not bounded"))
        );
        for climbing in ["", "/workload.slice", "workload.slice/../etc", "a//b"] {
            assert!(bounds(Path::new("/"), climbing).is_err(), "{climbing}");
        }
    }
}
