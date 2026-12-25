// SPDX-License-Identifier: Apache-2.0

//! The container host's unit (roadmap M5.1, decision 0148): what k3s's unit
//! says in place of §12's baseline, under the exception granted under
//! Q-550 (CONTRIBUTING §15.17).

use std::fmt::Write as _;

use atomos_config::project::DELEGATED_CONTROLLERS;

/// What the container host's unit says in place of the baseline
/// ([`atomos_program_manifest::Exception::ContainerHost`]): why `NoNewPrivileges` is lifted
/// with the rest; its control groups are k3s's own, delegated with the
/// kubelet's controllers named ([`DELEGATED_CONTROLLERS`]), which systemd
/// therefore enables from the root down to the unit, the kubelet's root
/// among them (roadmap M5.180); what it started is left running when it
/// stops; and how many processes it may start, as k3s's own unit says them.
/// How long its start may take and how many files it may open are the
/// service's own, said as every unit says them.
pub(super) fn container_host(out: &mut String) {
    let _ = writeln!(
        out,
        "# No NoNewPrivileges: every process it starts inherits it, and\n\
         # KubeVirt's handler is privileged and its launcher needs file\n\
         # capabilities (decision 0148). A container is held to it by its\n\
         # admission: the restricted standard forbids escalation.\n\
         # The kubelet's controllers are delegated by name: systemd enables\n\
         # them down to here, the kubelet's root among the groups on the way,\n\
         # and nothing else writes a group systemd made.\n\
         Delegate={}\n\
         KillMode=process\n\
         LimitNPROC=infinity",
        DELEGATED_CONTROLLERS.join(" ")
    );
}
