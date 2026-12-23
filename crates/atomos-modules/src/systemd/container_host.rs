// SPDX-License-Identifier: Apache-2.0

//! The container host's unit (roadmap M5.1, decision 0148): what k3s's unit
//! says in place of §12's baseline, under the exception granted under
//! Q-550 (CONTRIBUTING §15.17).

use std::fmt::Write as _;

/// What the container host's unit says in place of the baseline
/// ([`atomos_program_manifest::Exception::ContainerHost`]): why `NoNewPrivileges` is lifted
/// with the rest, its control groups k3s's own, what it started left
/// running when it stops, and how many processes it may start -- as k3s's
/// own unit says them. How long its start may take and how many files it
/// may open are the service's own, said as every unit says them.
pub(super) fn container_host(out: &mut String) {
    let _ = writeln!(
        out,
        "# No NoNewPrivileges: every process it starts inherits it, and\n\
         # KubeVirt's handler is privileged and its launcher needs file\n\
         # capabilities (decision 0148). A container is held to it by its\n\
         # admission: the restricted standard forbids escalation.\n\
         Delegate=yes\n\
         KillMode=process\n\
         LimitNPROC=infinity"
    );
}
