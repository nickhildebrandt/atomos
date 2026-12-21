// SPDX-License-Identifier: Apache-2.0

//! The container host's unit (roadmap M5.1, decision 0148): what k3s's unit
//! says in place of §12's baseline, under the exception granted under
//! Q-550 (CONTRIBUTING §15.17), and the layer it runs in, below the base
//! (decision 0152's rule).

use std::fmt::Write as _;

use super::Exception;

/// What the container host's unit says in place of the baseline
/// ([`Exception::ContainerHost`]): why, the whole of `/proc` said where the
/// build's audit reads it, why `NoNewPrivileges` is lifted with the rest,
/// its control groups k3s's own,
/// what it started left running when it stops, a start as long as its
/// cluster takes, and what it may open and start -- as k3s's own unit says
/// them.
pub(super) fn container_host(out: &mut String) {
    let _ = writeln!(
        out,
        "# Excepted from the baseline (§12, §5a): this unit {}.\n\
         {}=the exception granted under Q-550, CONTRIBUTING §15.17\n\
         # No NoNewPrivileges: every process it starts inherits it, and\n\
         # KubeVirt's handler is privileged and its launcher needs file\n\
         # capabilities (decision 0148). A container is held to it by its\n\
         # admission: the restricted standard forbids escalation.",
        Exception::ContainerHost.because(),
        atomos_config::accounts::WHOLE_PROC
    );
    let _ = writeln!(
        out,
        "Delegate=yes\n\
         KillMode=process\n\
         # Its start ends once its cluster answers, which takes as long as too\n\
         # few of the other members are there: stopped at a time, it would\n\
         # only start over.\n\
         TimeoutStartSec=infinity\n\
         LimitNOFILE=1048576\n\
         LimitNPROC=infinity"
    );
    workload(out);
}

/// The layer the container host runs in (decision 0152): the workload's
/// slice, below the base, with every pod it starts below it too (the
/// kubelet's root, `atomos-node cluster-join`'s reservations); throttled
/// above the memory k3s is measured to take (measurement 0136), never more
/// of the processors than any other unit of the workload, and four fifths
/// of the machine's tasks at the most -- the workload's own share.
fn workload(out: &mut String) {
    use atomos_config::project::{WORKLOAD_SLICE, WORKLOAD_TASKS_PERCENT};
    let _ = writeln!(
        out,
        "# The workload's layer, below the base (decision 0152): throttled above\n\
         # what k3s is measured to take (measurement 0136), the workload's weight\n\
         # on the processors and its share of the machine's tasks.\n\
         Slice={WORKLOAD_SLICE}\n\
         MemoryHigh={}\n\
         CPUWeight={WORKLOAD_WEIGHT}\n\
         TasksMax={WORKLOAD_TASKS_PERCENT}%",
        atomos_config::requirements::CLUSTER_MEMORY
    );
}

/// The workload's weight on the processors (decision 0152): the base's is
/// ten times it.
const WORKLOAD_WEIGHT: u32 = 100;
