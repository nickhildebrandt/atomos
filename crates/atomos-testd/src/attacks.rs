// SPDX-License-Identifier: Apache-2.0

//! The attack round (decision 0152): the claims that freeze, kill or starve
//! the workload to prove the base keeps serving, asked after every other
//! claim of a start that asks for them -- each once the machine is back as
//! it was before the round's first, so that no attack meets what the one
//! before it left: a unit of the workload still waiting for its restart,
//! k3s still starting. A machine that does not come back within
//! [`BACK_WITHIN`] is that attack's failure, said by its name.

use std::time::Duration;

use crate::answer::{self, Answer, Ran};
use crate::claim::Claim;

/// How long the machine is given to be back as it was before an attack:
/// k3s killed answers ready again within about two minutes of its start
/// (`k3s:below_the_base` gives it four), and every unit's start job ends
/// within its own `TimeoutStartSec=`, systemd's default 90 s.
pub(crate) const BACK_WITHIN: Duration = Duration::from_secs(240);

/// How long systemd is given to say what runs.
const SAID_WITHIN: Duration = Duration::from_secs(30);

/// The slice the workload runs in; the slices beneath it are named after
/// it, `workload-<name>.slice`.
const WORKLOAD: &str = "workload";

/// k3s's unit, which a machine of a cluster runs in its workload.
const K3S: &str = "k3s.service";

/// What ran in the workload before the round's first attack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Before {
    /// Every service of the workload that was running, starting or
    /// waiting for its restart.
    pub(crate) units: Vec<String>,
}

/// The round's attacks, each asked by `ask` once the machine is back as it
/// was before the first ([`back`]).
pub(crate) struct Round {
    /// What ran before the first, read as it is asked.
    before: std::cell::OnceCell<Result<Before, String>>,
}

impl Round {
    /// A round none of whose attacks was made yet.
    pub(crate) const fn begun() -> Self {
        Self {
            before: std::cell::OnceCell::new(),
        }
    }

    /// The attack `claim` made, once the machine is back as it was before
    /// the round's first; its failure, naming why, where it is not.
    pub(crate) fn made(&self, claim: &Claim, ask: impl Fn(&Claim) -> Answer) -> Answer {
        match self.before.get_or_init(taken) {
            Ok(before) => match back(before) {
                Ok(()) => ask(claim),
                Err(why) => Answer::Failed(format!(
                    "not made: the machine was not back as it was before the attack round \
                     within {} s: {why}",
                    BACK_WITHIN.as_secs()
                )),
            },
            Err(why) => Answer::Failed(format!(
                "not made: what ran before the attack round could not be read: {why}"
            )),
        }
    }
}

/// What runs in the workload now, as systemd says it.
fn taken() -> Result<Before, String> {
    let listed = said(&[
        "systemctl",
        "list-units",
        "--all",
        "--type=service",
        "--no-legend",
        "--plain",
    ])?;
    let names: Vec<&str> = listed
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    if names.is_empty() {
        return Ok(Before { units: Vec::new() });
    }
    let mut argv = vec![
        "systemctl",
        "show",
        "--property=Id,Slice,ActiveState,SubState,Transient",
    ];
    argv.extend(names);
    Ok(Before {
        units: running_in_the_workload(&said(&argv)?),
    })
}

/// The services `shown` -- `systemctl show` of each, `Id`, `Slice`,
/// `ActiveState`, `SubState` and `Transient`, a blank line apart -- says
/// are in the workload's slice or one beneath it and running, starting, or
/// waiting for their restart: each a unit of a file, which a start finds
/// again -- not one made for a while, which is gone once it ends.
pub(crate) fn running_in_the_workload(shown: &str) -> Vec<String> {
    shown
        .split("\n\n")
        .filter_map(|unit| {
            let property = |name: &str| {
                unit.lines()
                    .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
                    .unwrap_or_default()
            };
            let slice = property("Slice");
            let in_the_workload = slice
                .strip_suffix(".slice")
                .is_some_and(|slice| slice == WORKLOAD || slice.starts_with("workload-"));
            let running = matches!(
                property("ActiveState"),
                "active" | "reloading" | "activating" | "refreshing"
            ) || property("SubState").starts_with("auto-restart");
            let kept = property("Transient") != "yes";
            (in_the_workload && running && kept).then(|| property("Id").to_owned())
        })
        .filter(|id| !id.is_empty())
        .collect()
}

/// Whether the machine is back as it was `before`: each unit that ran
/// running again -- started where it is not, `systemctl start` returning
/// once its job is done, as systemd says it -- and k3s, where it ran,
/// ready: its node said ready by its API, which `kubectl wait` watches.
fn back(before: &Before) -> Result<(), String> {
    if before.units.is_empty() {
        return Ok(());
    }
    let mut argv = vec!["systemctl", "start"];
    argv.extend(before.units.iter().map(String::as_str));
    said(&argv).map_err(|why| format!("the workload's units did not start again: {why}"))?;
    if before.units.iter().any(|unit| unit == K3S) {
        let bound = format!("--timeout={}s", BACK_WITHIN.as_secs());
        said(&[
            "/usr/bin/k3s",
            "kubectl",
            "wait",
            "--for=condition=Ready",
            "node",
            "--all",
            &bound,
        ])
        .map_err(|why| format!("k3s did not answer ready again: {why}"))?;
    }
    Ok(())
}

/// What `argv` printed, where it ended well within [`BACK_WITHIN`]; why
/// not, where it did not.
fn said(argv: &[&str]) -> Result<String, String> {
    let patience = if argv.first() == Some(&"systemctl") && argv.get(1) == Some(&"show") {
        SAID_WITHIN
    } else {
        BACK_WITHIN
    };
    match answer::ran_once(argv, patience)? {
        Ran {
            worked: true,
            printed,
            ..
        } => Ok(printed),
        Ran { said, .. } => Err(said.trim().to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::running_in_the_workload;

    #[test]
    fn the_workload_s_running_units_are_its_own_and_its_slices_waiting_ones_among_them() {
        // Requirement: decision 0152, amended 2026-12-25 -- each attack is
        // made once the machine is back as it was. Technique: equivalence
        // partitioning over the slice (the workload's, one beneath it, the
        // base's, one whose name only begins alike), the state (running,
        // starting, waiting for its restart -- k3s killed by the attack
        // before, the cluster's QEMU run of 2026-12-25 -- stopped, failed)
        // and a unit made for a while, which no start finds again.
        // Oracle: systemd.unit(5), the slice's name its path.
        let shown = "Id=k3s.service\nSlice=workload.slice\nActiveState=activating\n\
                     SubState=auto-restart\n\n\
                     Id=web.service\nSlice=workload.slice\nActiveState=active\nSubState=running\n\n\
                     Id=pod.service\nSlice=workload-pods.slice\nActiveState=activating\n\
                     SubState=start\n\n\
                     Id=old.service\nSlice=workload.slice\nActiveState=deactivating\n\
                     SubState=auto-restart-queued\n\n\
                     Id=done.service\nSlice=workload.slice\nActiveState=inactive\nSubState=dead\n\n\
                     Id=broken.service\nSlice=workload.slice\nActiveState=failed\n\
                     SubState=failed\n\n\
                     Id=journald.service\nSlice=base-storage.slice\nActiveState=active\n\
                     SubState=running\n\n\
                     Id=look.service\nSlice=workloads.slice\nActiveState=active\nSubState=running\n\n\
                     Id=run-u7.service\nSlice=workload.slice\nActiveState=active\nSubState=running\n\
                     Transient=yes\n";
        assert_eq!(
            running_in_the_workload(shown),
            ["k3s.service", "web.service", "pod.service", "old.service"]
        );
        assert!(running_in_the_workload("").is_empty());
    }
}
