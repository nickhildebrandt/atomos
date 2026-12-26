// SPDX-License-Identifier: Apache-2.0

//! The drift a Lease's proof assumes is one fact with the clock the node
//! agent's machine keeps (archreview-r35 R35-7, narrowed by archreview-r42
//! R42-16): the boot clock a belief is measured on follows the kernel's
//! frequency, which the time service steers (`clock_gettime(2)`), so the rate
//! a holder's clock may be off by is the hardware's error and the time
//! service's steering together -- and two holders never overlap only while
//! that is within the drift the timing's reasoning allows
//! (`atomos_replication::timing`).

use atomos_replication::timing::Drift;

/// Verifies: REQ-REPLICATION-21. Technique: boundary. Oracle: specification.
#[test]
fn the_drift_a_lease_assumes_covers_the_time_service_s_steering_and_the_quartz() {
    // The time service's bound, a fraction of a second a second, in parts
    // per million.
    let steered = atomos_time::steering::MOST_FREQUENCY * 1e6;
    let hardware = f64::from(Drift::QUARTZ.parts());
    let assumed = f64::from(Drift::STANDARD.parts());
    assert!(
        steered + hardware <= assumed,
        "a clock steered by {steered} ppm on a quartz off by {hardware} ppm runs past the {assumed} ppm a Lease's proof assumes"
    );
}
