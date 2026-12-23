// SPDX-License-Identifier: Apache-2.0

//! Each workload unit weighed in a group of its own (REQ-BOOT-271): the
//! claim `layers:workload_units_weighed` as the typed kind the daemon
//! answers itself (`slice-units-hold`), its line as the build writes it,
//! and its breaker, a share said by nobody.

use atomos_config::expectations::{Breaker, Expectation, wire};
use atomos_config::layers::{Layer, WORKLOAD, WORKLOAD_UNIT_CPU};
use atomos_test_answer::Outcome;
use atomos_test_world::claim::{Check, SliceUnits, StandIn};

use super::layered;

/// The claim's line as the build writes it: the literal the daemon's own
/// reader is held to as well (`atomos-testd`'s `slice_units`;
/// docs/boot/testd.md, "Two implementations, one specification").
const LINE: &str = "layers:workload_units_weighed\t2\tlayers:-\tslice-units-hold\t\
                    workload.slice\tcpu\tCPUWeight\t100\tcpu.weight\t\
                    atomos-layers-upper.service\tSlice=workload.slice\tCPUWeight=100\n";

/// The claim, as every image makes it.
fn weighed() -> Expectation {
    layered("")
        .into_iter()
        .find(|claim| claim.id == "layers:workload_units_weighed")
        .expect("claimed")
}

/// Verifies: REQ-BOOT-271. Technique: example. Oracle: specification,
/// decision 0152 §2 as amended 2026-12-31 and docs/boot/testd.md.
///
/// Measurement 0500: with a share of its own on each workload unit, the
/// processor's controller weighs each in a group of its own. The claim
/// states as data what the daemon holds the machine to: the workload's
/// slice, the processor's controller it enables below it, the share's
/// property and its value, the group's file that holds it, and a stand-in
/// placed as every unit of the workload is, so that an empty workload is
/// asked too -- never a shell's words.
#[test]
fn every_workload_unit_is_claimed_weighed_by_the_typed_kind_its_stand_in_placed_as_each_is() {
    let placement: Vec<(String, String)> = Layer::Workload
        .placement()
        .into_iter()
        .map(|(directive, value)| (directive.to_owned(), value))
        .collect();
    assert_eq!(
        weighed().check,
        Check::SliceUnitsHold(SliceUnits {
            slice: WORKLOAD.to_owned(),
            controller: "cpu".to_owned(),
            property: "CPUWeight".to_owned(),
            value: u64::from(WORKLOAD_UNIT_CPU),
            file: "cpu.weight".to_owned(),
            stand_in: Some(StandIn {
                unit: "atomos-layers-upper.service".to_owned(),
                placement,
            }),
        })
    );
    // The one statement of a unit's place says the slice and the share the
    // claim holds every unit to.
    assert_eq!(
        Layer::Workload.placement(),
        [
            ("Slice", WORKLOAD.to_owned()),
            ("CPUWeight", WORKLOAD_UNIT_CPU.to_string())
        ]
    );
}

/// Verifies: REQ-BOOT-271. Technique: syntax. Oracle: specification,
/// docs/boot/testd.md -- the claim's line, field by field, the literal
/// the daemon's reader reads.
#[test]
fn the_claim_s_line_is_its_slice_controller_property_value_file_and_stand_in() {
    assert_eq!(wire::write(&[weighed()]), LINE);
}

/// Verifies: REQ-BOOT-271. Technique: example. Oracle: specification,
/// `systemd.resource-control(5)` -- `CPUWeight=` empty sets no weight,
/// which systemd says as `u64::MAX`, and the daemon as `not set`.
///
/// The breaker lays a drop-in over every service, read after each unit's
/// own, that says no share: the stand-in started under it and every
/// service of the workload hold none, another answer than the claim's.
#[test]
fn the_claim_is_broken_by_a_drop_in_over_every_service_that_says_no_share() {
    let claim = weighed();
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
    } = &claim.breaker
    else {
        panic!("{:?}", claim.breaker);
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert_eq!(
        breaks,
        "mkdir -p '/run/systemd/system/service.d' && printf %s '[Service]\nCPUWeight=\n' > \
         '/run/systemd/system/service.d/atomos-broken.conf' && systemctl daemon-reload"
    );
    assert_eq!(
        mends,
        "rm '/run/systemd/system/service.d/atomos-broken.conf' && systemctl daemon-reload"
    );
}
