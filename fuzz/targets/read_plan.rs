// SPDX-License-Identifier: Apache-2.0

//! A machine's network plan as the Network Manager reads it (§7: every
//! parser boundary): the file the image holds, written by atomos-settings
//! and read once at the service's start.
//!
//! What reads holds together, and is written again as a plan that reads
//! back as itself; its intended state, compared with a kernel that has
//! nothing, makes links and rules, and takes nothing away.
//!
//! Checksums: none.

use atomos_netlink::route::Observed;
use atomos_network_manager::intended::{Facts, intended};
use atomos_network_manager::kernel::Action;
use atomos_network_manager::reconciler::compare;

/// One run: read the input as a network plan.
fn exercise(data: &[u8]) {
    let Ok(plan) = atomos_network_plan::read(data) else {
        return;
    };
    assert_eq!(
        atomos_network_plan::read(plan.json().as_bytes())
            .ok()
            .as_ref(),
        Some(&plan)
    );
    let wanted = intended(&plan, &Facts::default());
    assert_eq!(wanted.links.len(), plan.links.len());
    let comparison = compare(&wanted, &Observed::default(), false);
    assert!(comparison.conflicts.is_empty());
    for action in &comparison.actions {
        assert!(
            matches!(action, Action::Create { .. } | Action::AddRule(_)),
            "{action}"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
