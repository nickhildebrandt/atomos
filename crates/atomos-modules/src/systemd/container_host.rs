// SPDX-License-Identifier: Apache-2.0

//! The container host's unit (roadmap M5.1, decision 0148): what k3s's unit
//! says in place of §12's baseline, under the exception granted under
//! Q-550 (CONTRIBUTING §15.17).

use std::fmt::Write as _;

use atomos_config::project::{DELEGATED_CONTROLLERS, K3S_SUBGROUP};

/// What the container host's unit says in place of the baseline
/// ([`atomos_program_manifest::Exception::ContainerHost`]): why `NoNewPrivileges` is lifted
/// with the rest; its control groups are k3s's own, delegated with the
/// kubelet's controllers named ([`DELEGATED_CONTROLLERS`]), which systemd
/// therefore enables from the root down to the unit, the kubelet's root
/// (roadmap M5.180) -- k3s's processes in a subgroup of them, the pods
/// beside it, every one of them written by k3s alone with the control-group
/// file system's driver; what it started is left running when it stops;
/// and how many processes and tasks it may start, as k3s's own unit says
/// them -- the tasks bounded by the workload's slice alone, its pods being
/// below its group. How long its start may take and how many files it may
/// open are the service's own, said as every unit says them.
pub(super) fn container_host(out: &mut String) {
    let _ = writeln!(
        out,
        "# No NoNewPrivileges: every process it starts inherits it, and\n\
         # KubeVirt's handler is privileged and its launcher needs file\n\
         # capabilities (decision 0148). A container is held to it by its\n\
         # admission: the restricted standard forbids escalation.\n\
         # The kubelet's controllers are delegated by name: systemd enables\n\
         # them down to here, the kubelet's root, and nothing else writes a\n\
         # group systemd made.\n\
         Delegate={}\n\
         # Its control groups have one writer, k3s: without INVOCATION_ID it\n\
         # runs runc and the kubelet with the control-group file system's\n\
         # driver below its own group, where systemd never applies a\n\
         # container's devices again over those KubeVirt grants a VM's\n\
         # hotplugged volume (roadmap M11.22, measurement 0408).\n\
         UnsetEnvironment=INVOCATION_ID\n\
         DelegateSubgroup={K3S_SUBGROUP}\n\
         KillMode=process\n\
         LimitNPROC=infinity\n\
         # Its pods are below its group: bounded by the workload's slice's\n\
         # tasks, not by systemd's default for a service (DefaultTasksMax).\n\
         TasksMax=infinity",
        DELEGATED_CONTROLLERS.join(" ")
    );
}
