// SPDX-License-Identifier: Apache-2.0

//! A developer at a desktop session, as the owner's rule wants her: the
//! terminal fully usable (Q-575), and no wall in her way that no secret of
//! another asks for (CONTRIBUTING.md §12, "Isolation never stands in the
//! way of use"; the desktop's rulebook R18.10).

// Who may trace a process: Yama's scope 1 with a desktop session, its
// debugger tracing what it starts and no secret holder, and 2 without one
// (Q-575, Q-577); each holder's condition, the user namespace its program
// was executed in (finding attack-r48-1).
#[path = "traced.rs"]
mod traced;
// The workflow suite: a developer's ten workflows on one boot of a
// desktop session meeting no wall, and the breakers each refused by its
// own wall alone (roadmap M4.79).
#[path = "workflows.rs"]
mod workflows;
