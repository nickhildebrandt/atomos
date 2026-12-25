// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-MIGRATIONS-36. Technique: fuzz. Oracle: invariant.
//!
//! The deterministic simulation of migrations (roadmap M16.12) driven by
//! any input: its first eight bytes the seed -- little-endian, the fleet
//! and the adversary's rates drawn from it -- and the rest the tape the
//! run's chance reads first, a byte a choice -- a crash, a held
//! observation, a failed step, a partition, the reconciler taken down
//! between its effects or taken for dead while it decides on -- the seed's
//! generator after it. The reference planner plans for the fleet and the
//! reference reconciler of `atomos-migrate-simulator` carries the plan out
//! under it, and no invariant of the ten may break: no budget exceeded for
//! one tick, no irreversible step before its group's finalisation, no
//! finalisation while a member runs an older binary, no effect that is not
//! idempotent repeated after a resume, every wait ended by its deadline,
//! repair admitted first, no isolation without an admission, complete only
//! when carried out, no effect under a lease its sender does not hold, no
//! halt without a cause. A schedule that breaks one is the reproducer, its
//! trace printed -- its first line the seed and the tape. The planner and
//! the executor (roadmap M16.2, M16.7) take the references' places here as
//! they land. Its seeds are a quiet fleet, one whose tape crashes and
//! fails early, one whose tape takes the reconciler down at once, and
//! seeds the property tests showed with every kind of fault.

use atomos_migrate_simulator::planner::ReferencePlanner;
use atomos_migrate_simulator::reference::Reference;
use atomos_migrate_simulator::run::simulate;
use atomos_migrate_simulator::scenario::Scenario;

/// The input as a schedule, run, and every invariant held.
fn exercise(data: &[u8]) {
    let scenario = Scenario::read(data);
    let simulation = simulate(&scenario, ReferencePlanner, Reference::new);
    assert!(
        simulation.violations.is_empty(),
        "{:?}\n{}",
        simulation.violations,
        simulation.trace
    );
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("drive_migrations: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
