// SPDX-License-Identifier: Apache-2.0

//! A machine's network plan as the Network Manager reads it (§7: every
//! parser boundary): the file the image holds, written by atomos-settings
//! and read once at the service's start.
//!
//! What reads holds together, and is written again as a plan that reads
//! back as itself; its links have the order they are made in, as the
//! program reads it; its intended state, compared with a kernel that has
//! nothing, makes links and rules, and takes nothing away.
//!
//! Checksums: none.

use atomos_netlink::route::Observed;
use atomos_network_manager::departure::Held;
use atomos_network_manager::intended::{Facts, intended};
use atomos_network_manager::kernel::Action;
use atomos_network_manager::profile::layer::Layer;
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
    let Ok(plan) = plan.ordered() else {
        panic!("a plan that reads has an order its links are made in");
    };
    let wanted = intended(&plan, &Layer::default(), &Facts::default());
    assert_eq!(wanted.links.len(), plan.links.len());
    let comparison = compare(&wanted, &Observed::default(), false, &Held::new());
    assert!(comparison.conflicts.is_empty());
    for action in &comparison.actions {
        assert!(
            matches!(action, Action::Create { .. } | Action::AddRule(_)),
            "{action}"
        );
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_plan: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
