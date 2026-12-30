// SPDX-License-Identifier: Apache-2.0

//! A plan carried out: each transition of the rollout, every deviation
//! halting it before the next wave, a person's acknowledgement going on,
//! and -- over generated courses -- every deviation an oracle of its own
//! names halting it, and nothing ever pushed but the plan's next wave, once
//! (CONTRIBUTING §11e).

mod common;

use std::collections::BTreeSet;

use atomos_rollout::fleet::{Member, Presence};
use atomos_rollout::plan::{WavePlan, plan};
use atomos_rollout::profile::{ARRIVAL, DAY, HOUR, Profile};
use atomos_rollout::record::{self, Entry};
use atomos_rollout::rollout::{Deviation, Error, Kind, Observation, Rollout, Step};
use proptest::prelude::*;

use common::{BEFORE, TARGET, fleet, fleets, machine, patch, present, versions};

/// A version the plan names for no machine.
const OTHER: &str = "20261224t0000z";

/// The version's deadline: thirty days after the rollout began.
const DEADLINE: u64 = 30 * DAY;

/// Three desks at one site -- two models, one desk idle -- one on the
/// version already and a laptop away: a canary of `desk-1` and `desk-3`,
/// then `desk-2`.
fn planned(profile: Profile) -> WavePlan {
    let members = vec![
        machine("desk-1", "desks", "21HM0042GE", "berlin"),
        present(
            machine("desk-2", "desks", "21HM0042GE", "berlin"),
            Presence::Idle,
        ),
        machine("desk-3", "desks", "20XW0001GE", "berlin"),
        Member {
            runs: TARGET.to_owned(),
            ..machine("desk-9", "desks", "21HM0042GE", "berlin")
        },
        present(
            machine("laptop-1", "desks", "21HM0042GE", "berlin"),
            Presence::Absent,
        ),
    ];
    plan(&patch(), &fleet(&["berlin"], members), profile).expect("a plan")
}

/// What a machine says running `version`, settled or not, failing
/// `failing`, its boot assessment never fallen back.
fn runs(version: &str, settled: bool, failing: &[&str]) -> Observation {
    Observation::Runs {
        version: version.to_owned(),
        settled,
        failing: failing.iter().map(|claim| (*claim).to_owned()).collect(),
        fell_back_from: None,
    }
}

/// What a machine says whose boot assessment fell back from [`TARGET`] to
/// [`BEFORE`].
fn fallen() -> Observation {
    Observation::Runs {
        version: BEFORE.to_owned(),
        settled: true,
        failing: BTreeSet::new(),
        fell_back_from: Some(TARGET.to_owned()),
    }
}

/// `machines` seen on the version before, settled, failing nothing, at
/// `at`.
fn see(rollout: &mut Rollout, machines: &[&str], at: u64) {
    for machine in machines {
        rollout
            .observed(machine, &runs(BEFORE, true, &[]), at)
            .expect("observed");
    }
}

/// A rollout of [`planned`] begun at 0, its canary seen at 0.
fn begun(profile: Profile) -> Rollout {
    let mut rollout = Rollout::new(planned(profile), 0, DEADLINE);
    see(&mut rollout, &["desk-1", "desk-3"], 0);
    rollout
}

/// The machines of the step, where it is a push.
fn pushing(rollout: &Rollout) -> Option<(usize, Vec<String>)> {
    match rollout.step() {
        Step::Push { wave, machines } => Some((
            wave,
            machines
                .iter()
                .map(|member| member.machine.clone())
                .collect(),
        )),
        _ => None,
    }
}

/// The machines of the step, where it is to see them, and by when.
fn observing(rollout: &Rollout) -> Option<(usize, Vec<String>, u64)> {
    match rollout.step() {
        Step::Observe {
            wave,
            machines,
            until,
        } => Some((
            wave,
            machines
                .iter()
                .map(|member| member.machine.clone())
                .collect(),
            until,
        )),
        _ => None,
    }
}

/// The deviations the rollout is halted at, as (machine, kind).
fn halted(rollout: &Rollout) -> Vec<(String, Kind)> {
    match rollout.step() {
        Step::Halted(deviations) => deviations
            .iter()
            .map(|deviation| (deviation.machine.clone(), deviation.kind.clone()))
            .collect(),
        _ => Vec::new(),
    }
}

/// The deviations the rollout is halted at, whole.
fn deviations(rollout: &Rollout) -> Vec<Deviation> {
    match rollout.step() {
        Step::Halted(deviations) => deviations.to_vec(),
        other => panic!("not halted: {other:?}"),
    }
}

/// `machines` observed arriving -- unreached, then settled on the version
/// -- at `at`.
fn arrive(rollout: &mut Rollout, machines: &[&str], at: u64) {
    for machine in machines {
        rollout
            .observed(machine, &Observation::Unreached, at)
            .expect("observed");
        rollout
            .observed(machine, &runs(TARGET, true, &[]), at)
            .expect("observed");
    }
}

/// One deviation of `machine`, of `kind`.
fn one(machine: &str, kind: Kind) -> Vec<(String, Kind)> {
    vec![(machine.to_owned(), kind)]
}

/// Verifies: REQ-UPDATE-151, REQ-UPDATE-216. Technique: state-transition. Oracle: specification.
#[test]
fn a_rollout_sees_pushes_and_observes_each_wave_in_turn() {
    let mut rollout = Rollout::new(planned(Profile::Normal), 0, DEADLINE);
    assert_eq!(
        observing(&rollout),
        Some((1, vec!["desk-1".to_owned(), "desk-3".to_owned()], ARRIVAL))
    );
    see(&mut rollout, &["desk-1"], 10);
    assert_eq!(
        observing(&rollout),
        Some((1, vec!["desk-3".to_owned()], ARRIVAL))
    );
    // Before its wave's machines were seen, nothing is pushed.
    assert_eq!(rollout.pushed(10), Err(Error::NoPush));
    see(&mut rollout, &["desk-3"], 20);
    assert_eq!(
        pushing(&rollout),
        Some((1, vec!["desk-1".to_owned(), "desk-3".to_owned()]))
    );
    rollout.pushed(1000).expect("pushed");
    assert_eq!(
        rollout.step(),
        Step::Await {
            wave: 1,
            until: 1000 + ARRIVAL
        }
    );
    // Not yet restarted, or on trial: no deviation.
    rollout
        .observed("desk-1", &runs(BEFORE, true, &[]), 1010)
        .expect("observed");
    rollout
        .observed("desk-1", &runs(TARGET, false, &[]), 1100)
        .expect("observed");
    rollout
        .observed("desk-1", &runs(TARGET, true, &[]), 1200)
        .expect("observed");
    assert_eq!(
        rollout.step(),
        Step::Await {
            wave: 1,
            until: 1000 + ARRIVAL
        }
    );
    arrive(&mut rollout, &["desk-3"], 1300);
    assert_eq!(
        rollout.step(),
        Step::Await {
            wave: 1,
            until: 1300 + DAY
        }
    );
    rollout.elapsed(1300 + DAY - 1);
    assert!(matches!(rollout.step(), Step::Await { .. }));
    rollout.elapsed(1300 + DAY);
    assert_eq!(
        observing(&rollout),
        Some((2, vec!["desk-2".to_owned()], 1300 + DAY + ARRIVAL))
    );
    see(&mut rollout, &["desk-2"], 1300 + DAY);
    assert_eq!(pushing(&rollout), Some((2, vec!["desk-2".to_owned()])));
    rollout.pushed(1300 + DAY).expect("pushed");
    arrive(&mut rollout, &["desk-2"], 1400 + DAY);
    rollout.elapsed(1400 + 2 * DAY);
    assert_eq!(rollout.step(), Step::Done);
    assert_eq!(rollout.pushed(1500 + 2 * DAY), Err(Error::NoPush));
    assert_eq!(rollout.acknowledged(), &[] as &[Deviation]);
    assert_eq!(rollout.plan().waves().len(), 2);
}

/// Verifies: REQ-UPDATE-152, REQ-UPDATE-216. Technique: decision-table. Oracle: specification.
#[test]
fn a_canary_whose_boot_assessment_fell_back_halts_the_rollout_before_its_second_wave() {
    let mut rollout = begun(Profile::Normal);
    rollout.pushed(0).expect("pushed");
    rollout
        .observed("desk-1", &Observation::Unreached, 100)
        .expect("observed");
    rollout
        .observed("desk-1", &fallen(), 200)
        .expect("observed");
    assert_eq!(
        halted(&rollout),
        one(
            "desk-1",
            Kind::FellBack {
                runs: BEFORE.to_owned()
            }
        )
    );
    // Halted, it waits for a person whatever the time.
    rollout.elapsed(10 * DAY);
    assert!(matches!(rollout.step(), Step::Halted(_)));
    assert_eq!(rollout.pushed(10 * DAY), Err(Error::NoPush));
    // Away a while and back on the version before, with no fall-back
    // recorded, it is still on its way: no fall-back is guessed.
    let mut rollout = begun(Profile::Normal);
    rollout.pushed(0).expect("pushed");
    rollout
        .observed("desk-1", &Observation::Unreached, 100)
        .expect("observed");
    rollout
        .observed("desk-1", &runs(BEFORE, true, &[]), 200)
        .expect("observed");
    assert_eq!(halted(&rollout), Vec::new());
    // Before its wave was pushed, a fall-back recorded is an old one.
    let mut rollout = begun(Profile::Normal);
    rollout.observed("desk-2", &fallen(), 10).expect("observed");
    assert_eq!(halted(&rollout), Vec::new());
    // Arrived, the version before is no longer the plan's for it.
    let mut rollout = begun(Profile::Normal);
    rollout.pushed(0).expect("pushed");
    arrive(&mut rollout, &["desk-1"], 100);
    rollout
        .observed("desk-1", &runs(BEFORE, true, &[]), 200)
        .expect("observed");
    assert_eq!(
        halted(&rollout),
        one(
            "desk-1",
            Kind::UnplannedVersion {
                runs: BEFORE.to_owned()
            }
        )
    );
}

/// Verifies: REQ-UPDATE-152, REQ-UPDATE-216. Technique: boundary. Oracle: specification.
#[test]
fn a_machine_that_does_not_arrive_within_the_arrival_halts_the_rollout() {
    let mut rollout = begun(Profile::Normal);
    rollout.pushed(0).expect("pushed");
    arrive(&mut rollout, &["desk-1"], 100);
    rollout.elapsed(ARRIVAL - 1);
    assert_eq!(halted(&rollout), Vec::new());
    rollout.elapsed(ARRIVAL);
    assert_eq!(halted(&rollout), one("desk-3", Kind::MissedArrival));
}

/// Verifies: REQ-UPDATE-152, REQ-UPDATE-216. Technique: state-transition. Oracle: specification.
#[test]
fn a_machine_not_seen_before_its_wave_halts_it_and_once_acknowledged_is_still_awaited_after_it() {
    let mut rollout = Rollout::new(planned(Profile::Normal), 0, DEADLINE);
    see(&mut rollout, &["desk-1"], 10);
    rollout.elapsed(ARRIVAL - 1);
    assert!(matches!(rollout.step(), Step::Observe { .. }));
    rollout.elapsed(ARRIVAL);
    assert_eq!(halted(&rollout), one("desk-3", Kind::Unseen));
    let found = deviations(&rollout);
    rollout.resume(&found, ARRIVAL + 10).expect("resumed");
    // The wave is the plan's, whole, pushed once.
    assert_eq!(
        pushing(&rollout),
        Some((1, vec!["desk-1".to_owned(), "desk-3".to_owned()]))
    );
    rollout.pushed(ARRIVAL + 20).expect("pushed");
    arrive(&mut rollout, &["desk-1"], ARRIVAL + 30);
    // The acknowledgement was of its not being seen, not of its arrival.
    assert_eq!(
        rollout.step(),
        Step::Await {
            wave: 1,
            until: 2 * ARRIVAL + 20
        }
    );
    rollout.elapsed(2 * ARRIVAL + 20);
    assert_eq!(halted(&rollout), one("desk-3", Kind::MissedArrival));
    let found = deviations(&rollout);
    rollout.resume(&found, 3 * ARRIVAL).expect("resumed");
    assert_eq!(
        rollout.step(),
        Step::Await {
            wave: 1,
            until: 3 * ARRIVAL + DAY
        }
    );
}

/// Verifies: REQ-UPDATE-216. Technique: state-transition. Oracle: specification.
#[test]
fn a_wave_none_of_whose_machines_was_seen_is_pushed_once_acknowledged_and_awaited_whole() {
    let mut rollout = Rollout::new(planned(Profile::Normal), 0, DEADLINE);
    rollout.elapsed(ARRIVAL);
    assert_eq!(halted(&rollout).len(), 2);
    let found = deviations(&rollout);
    rollout.resume(&found, ARRIVAL).expect("resumed");
    rollout.pushed(ARRIVAL + 5).expect("pushed");
    assert_eq!(
        rollout.step(),
        Step::Await {
            wave: 1,
            until: 2 * ARRIVAL + 5
        }
    );
    arrive(&mut rollout, &["desk-1", "desk-3"], ARRIVAL + 50);
    assert_eq!(
        rollout.step(),
        Step::Await {
            wave: 1,
            until: ARRIVAL + 50 + DAY
        }
    );
}

/// Verifies: REQ-UPDATE-152, REQ-UPDATE-216. Technique: boundary. Oracle: specification.
#[test]
fn a_machine_that_waits_for_its_people_is_awaited_until_its_restart_and_the_arrival_after() {
    let mut rollout = begun(Profile::Normal);
    rollout.pushed(0).expect("pushed");
    let written = Observation::Written {
        version: TARGET.to_owned(),
        restarts_by: 5 * HOUR,
    };
    rollout.observed("desk-3", &written, 60).expect("observed");
    arrive(&mut rollout, &["desk-1"], 100);
    assert_eq!(
        rollout.step(),
        Step::Await {
            wave: 1,
            until: 5 * HOUR + ARRIVAL
        }
    );
    rollout.elapsed(ARRIVAL);
    rollout.elapsed(5 * HOUR + ARRIVAL - 1);
    assert_eq!(halted(&rollout), Vec::new());
    rollout.elapsed(5 * HOUR + ARRIVAL);
    assert_eq!(halted(&rollout), one("desk-3", Kind::MissedArrival));
    // A version written where no wave pushed it, or another than the
    // plan's, deviates.
    for (machine, version) in [("desk-2", TARGET), ("desk-1", OTHER)] {
        let mut rollout = begun(Profile::Normal);
        rollout.pushed(0).expect("pushed");
        let written = Observation::Written {
            version: version.to_owned(),
            restarts_by: HOUR,
        };
        rollout.observed(machine, &written, 10).expect("observed");
        assert_eq!(
            halted(&rollout),
            one(
                machine,
                Kind::UnplannedVersion {
                    runs: version.to_owned()
                }
            )
        );
    }
}

/// Verifies: REQ-UPDATE-216. Technique: decision-table. Oracle: specification.
#[test]
fn a_machine_on_a_version_the_plan_does_not_name_for_it_now_halts_the_rollout() {
    let unplanned = |machine: &str, version: &str| {
        one(
            machine,
            Kind::UnplannedVersion {
                runs: version.to_owned(),
            },
        )
    };
    // A machine of the second wave on the version before its wave.
    let mut rollout = begun(Profile::Normal);
    rollout
        .observed("desk-2", &runs(TARGET, true, &[]), 10)
        .expect("observed");
    assert_eq!(halted(&rollout), unplanned("desk-2", TARGET));
    // A machine pushed to that runs a third version.
    let mut rollout = begun(Profile::Normal);
    rollout.pushed(0).expect("pushed");
    rollout
        .observed("desk-3", &runs(OTHER, true, &[]), 10)
        .expect("observed");
    assert_eq!(halted(&rollout), unplanned("desk-3", OTHER));
    // A machine on the version already that runs the one before, and one
    // left for later that runs the version: both deviate.
    let mut rollout = begun(Profile::Normal);
    rollout
        .observed("desk-9", &runs(BEFORE, true, &[]), 10)
        .expect("observed");
    rollout
        .observed("laptop-1", &runs(TARGET, true, &[]), 10)
        .expect("observed");
    assert_eq!(halted(&rollout).len(), 2);
    // Each as planned is none.
    let mut rollout = begun(Profile::Normal);
    for (machine, version) in [("desk-9", TARGET), ("laptop-1", BEFORE), ("desk-2", BEFORE)] {
        rollout
            .observed(machine, &runs(version, true, &[]), 10)
            .expect("observed");
        rollout
            .observed(machine, &Observation::Unreached, 20)
            .expect("observed");
    }
    assert!(matches!(rollout.step(), Step::Push { wave: 1, .. }));
}

/// The rollout with `desk-1` seen failing `before` -- or not seen, and
/// acknowledged so, where `None` -- and `desk-2`, its image and model in
/// the next wave, failing `cohort` where it was seen; the canary pushed and
/// `desk-1` arrived failing `after`: the deviations it is halted at.
fn claims(before: Option<&[&str]>, cohort: Option<&[&str]>, after: &[&str]) -> Vec<(String, Kind)> {
    let mut rollout = Rollout::new(planned(Profile::Normal), 0, DEADLINE);
    see(&mut rollout, &["desk-3"], 0);
    if let Some(cohort) = cohort {
        rollout
            .observed("desk-2", &runs(BEFORE, true, cohort), 0)
            .expect("observed");
    }
    if let Some(before) = before {
        rollout
            .observed("desk-1", &runs(BEFORE, true, before), 0)
            .expect("observed");
    } else {
        rollout.elapsed(ARRIVAL);
        let found = deviations(&rollout);
        rollout.resume(&found, ARRIVAL).expect("resumed");
    }
    rollout.pushed(ARRIVAL).expect("pushed");
    rollout
        .observed("desk-1", &Observation::Unreached, ARRIVAL + 20)
        .expect("observed");
    rollout
        .observed("desk-1", &runs(TARGET, true, after), ARRIVAL + 30)
        .expect("observed");
    halted(&rollout)
}

/// Verifies: REQ-UPDATE-152, REQ-UPDATE-216. Technique: decision-table. Oracle: specification.
#[test]
fn a_claim_is_judged_against_itself_before_and_the_cohort_not_yet_updated() {
    let fails = one(
        "desk-1",
        Kind::ClaimFails {
            claim: "time:synchronised".to_owned(),
        },
    );
    let claim: &[&str] = &["time:synchronised"];
    // Held before, and on the cohort: the version's.
    assert_eq!(claims(Some(&[]), Some(&[]), claim), fails);
    // Held before, the cohort not seen: the version's.
    assert_eq!(claims(Some(&[]), None, claim), fails);
    // Not seen before, held on the cohort: the version's.
    assert_eq!(claims(None, Some(&[]), claim), fails);
    // Failing on the cohort too: a fault of them all, not the wave's.
    assert_eq!(claims(Some(&[]), Some(claim), claim), vec![]);
    // Failing before: not the version's.
    assert_eq!(claims(Some(claim), Some(&[]), claim), vec![]);
    // Nothing shows it ever held: no deviation is claimed without it.
    assert_eq!(claims(None, None, claim), vec![]);
}

/// Verifies: REQ-UPDATE-216. Technique: state-transition. Oracle: specification.
#[test]
fn a_halted_rollout_goes_on_only_with_every_deviation_acknowledged_and_pushes_nothing_again() {
    let mut rollout = begun(Profile::Normal);
    assert_eq!(
        rollout.resume(&[], 0),
        Err(Error::Unacknowledged {
            halted: "nothing".to_owned()
        })
    );
    rollout.pushed(0).expect("pushed");
    arrive(&mut rollout, &["desk-1"], 100);
    rollout.elapsed(ARRIVAL);
    let found = deviations(&rollout);
    assert_eq!(found.len(), 1);
    // Acknowledging another deviation goes on with nothing.
    let other = Deviation {
        machine: "desk-1".to_owned(),
        ..found[0].clone()
    };
    let refused = rollout.resume(&[other], ARRIVAL + 10).expect_err("refused");
    assert_eq!(
        refused.to_string(),
        "the rollout is halted at desk-3 did not arrive: it was not seen in time running the \
         version pushed to it, proven and marked good, and goes on only once each of them is \
         acknowledged, by its machine and what deviated"
    );
    assert!(matches!(rollout.step(), Step::Halted(_)));
    rollout.resume(&found, ARRIVAL + 100).expect("resumed");
    assert_eq!(rollout.acknowledged(), found.as_slice());
    // The wave is observed a whole window from the person's act on, the
    // machine that did not arrive waited for no more and pushed nothing.
    assert_eq!(
        rollout.step(),
        Step::Await {
            wave: 1,
            until: ARRIVAL + 100 + DAY
        }
    );
    rollout.elapsed(ARRIVAL + 100 + DAY);
    see(&mut rollout, &["desk-2"], ARRIVAL + 100 + DAY);
    assert_eq!(pushing(&rollout), Some((2, vec!["desk-2".to_owned()])));
    // A new deviation halts before the push; resumed, the wave is still to
    // be pushed: once.
    rollout
        .observed("desk-1", &runs(OTHER, true, &[]), ARRIVAL + 100 + DAY)
        .expect("observed");
    assert_eq!(
        halted(&rollout),
        one(
            "desk-1",
            Kind::UnplannedVersion {
                runs: OTHER.to_owned()
            }
        )
    );
    let found = deviations(&rollout);
    rollout.resume(&found, ARRIVAL + 2 * DAY).expect("resumed");
    assert_eq!(pushing(&rollout), Some((2, vec!["desk-2".to_owned()])));
}

/// Verifies: REQ-UPDATE-216. Technique: state-transition. Oracle: specification.
#[test]
fn a_deviation_in_a_window_restarts_it_once_acknowledged_and_one_after_the_last_wave_halts_too() {
    let mut rollout = begun(Profile::Normal);
    rollout.pushed(0).expect("pushed");
    arrive(&mut rollout, &["desk-1", "desk-3"], 100);
    rollout
        .observed("desk-3", &fallen(), 200)
        .expect("observed");
    // Said again, it is the same deviations; halted, the window's end
    // gives way to nothing.
    rollout
        .observed("desk-3", &fallen(), 300)
        .expect("observed");
    rollout.elapsed(100 + DAY);
    let found = deviations(&rollout);
    assert_eq!(
        halted(&rollout),
        vec![
            (
                "desk-3".to_owned(),
                Kind::FellBack {
                    runs: BEFORE.to_owned()
                }
            ),
            (
                "desk-3".to_owned(),
                Kind::UnplannedVersion {
                    runs: BEFORE.to_owned()
                }
            ),
        ]
    );
    rollout.resume(&found, 5000).expect("resumed");
    // Acknowledged, the same deviations found again halt nothing.
    rollout
        .observed("desk-3", &fallen(), 5001)
        .expect("observed");
    assert_eq!(
        rollout.step(),
        Step::Await {
            wave: 1,
            until: 5000 + DAY
        }
    );
    rollout.elapsed(5000 + DAY);
    see(&mut rollout, &["desk-2"], 5000 + DAY);
    rollout.pushed(5000 + DAY).expect("pushed");
    arrive(&mut rollout, &["desk-2"], 5100 + DAY);
    rollout.elapsed(5100 + 2 * DAY);
    assert_eq!(rollout.step(), Step::Done);
    rollout.elapsed(6000 + 2 * DAY);
    rollout
        .observed("desk-2", &runs(OTHER, true, &[]), 5200 + 2 * DAY)
        .expect("observed");
    let found = deviations(&rollout);
    rollout.resume(&found, 6000 + 2 * DAY).expect("resumed");
    assert_eq!(rollout.step(), Step::Done);
}

/// Verifies: REQ-UPDATE-215, REQ-UPDATE-216. Technique: scenario. Oracle: specification.
#[test]
fn an_emergency_halts_where_a_normal_rollout_does_and_observes_each_wave_an_hour() {
    let mut rollout = begun(Profile::Emergency);
    rollout.pushed(0).expect("pushed");
    arrive(&mut rollout, &["desk-1", "desk-3"], 100);
    assert_eq!(
        rollout.step(),
        Step::Await {
            wave: 1,
            until: 100 + HOUR
        }
    );
    rollout.elapsed(100 + HOUR);
    see(&mut rollout, &["desk-2"], 100 + HOUR);
    rollout.pushed(100 + HOUR).expect("pushed");
    rollout
        .observed("desk-2", &Observation::Unreached, 200 + HOUR)
        .expect("observed");
    rollout
        .observed("desk-2", &fallen(), 300 + HOUR)
        .expect("observed");
    assert_eq!(
        halted(&rollout),
        one(
            "desk-2",
            Kind::FellBack {
                runs: BEFORE.to_owned()
            }
        )
    );
}

/// Verifies: REQ-UPDATE-216. Technique: partition. Oracle: specification.
#[test]
fn a_machine_the_plan_does_not_name_is_refused_and_each_deviation_is_said() {
    let mut rollout = begun(Profile::Normal);
    let refused = rollout
        .observed("desk-7", &Observation::Unreached, 0)
        .expect_err("refused");
    assert_eq!(refused, Error::Unnamed("desk-7".to_owned()));
    assert_eq!(refused.to_string(), "desk-7 is no machine of the plan");
    assert_eq!(
        Error::NoPush.to_string(),
        "the rollout's step is no push: nothing but its next wave is pushed, and only once"
    );
    let said = |kind: Kind| {
        Deviation {
            machine: "desk-1".to_owned(),
            kind,
            since: 0,
        }
        .to_string()
    };
    assert_eq!(
        said(Kind::FellBack {
            runs: BEFORE.to_owned()
        }),
        format!("desk-1 fell back to {BEFORE}: the version pushed to it did not complete a start")
    );
    assert_eq!(
        said(Kind::ClaimFails {
            claim: "time:synchronised".to_owned()
        }),
        "desk-1 fails the claim time:synchronised, which held on it before the version or holds \
         on its image and model not yet updated"
    );
    assert_eq!(
        said(Kind::Unseen),
        "desk-1 was not seen before its wave: its claims before the version are unknown"
    );
    assert_eq!(
        said(Kind::UnplannedVersion {
            runs: TARGET.to_owned()
        }),
        format!("desk-1 runs {TARGET}, which the plan does not name for it now")
    );
    let words: Vec<&str> = [
        Kind::FellBack {
            runs: String::new(),
        },
        Kind::ClaimFails {
            claim: String::new(),
        },
        Kind::Unseen,
        Kind::MissedArrival,
        Kind::LateRestart { restarts_by: 0 },
        Kind::UnplannedVersion {
            runs: String::new(),
        },
    ]
    .iter()
    .map(Kind::word)
    .collect();
    assert_eq!(words, Kind::WORDS);
}

/// Verifies: REQ-UPDATE-225. Technique: boundary. Oracle: specification.
#[test]
fn a_restart_promised_past_the_version_s_deadline_halts_the_rollout() {
    let written = |restarts_by: u64| Observation::Written {
        version: TARGET.to_owned(),
        restarts_by,
    };
    // At the deadline itself: awaited until then and the arrival after.
    let mut rollout = begun(Profile::Normal);
    rollout.pushed(0).expect("pushed");
    rollout
        .observed("desk-3", &written(DEADLINE), 10)
        .expect("observed");
    arrive(&mut rollout, &["desk-1"], 20);
    assert_eq!(
        rollout.step(),
        Step::Await {
            wave: 1,
            until: DEADLINE + ARRIVAL
        }
    );
    // A moment past it: a deviation, whenever it was said.
    rollout
        .observed("desk-3", &written(DEADLINE + 1), 30)
        .expect("observed");
    assert_eq!(
        halted(&rollout),
        one(
            "desk-3",
            Kind::LateRestart {
                restarts_by: DEADLINE + 1
            }
        )
    );
    assert_eq!(
        deviations(&rollout)[0].to_string(),
        format!(
            "desk-3 says it restarts into the version at {}, past the version's deadline",
            DEADLINE + 1
        )
    );
}

/// Verifies: REQ-UPDATE-216, REQ-UPDATE-225. Technique: boundary. Oracle: specification.
#[test]
fn the_last_moment_a_machine_may_restart_at_is_awaited_and_never_wraps() {
    let mut rollout = Rollout::new(planned(Profile::Normal), 1, u64::MAX);
    see(&mut rollout, &["desk-1", "desk-3"], 1);
    rollout.pushed(1).expect("pushed");
    for machine in ["desk-1", "desk-3"] {
        let written = Observation::Written {
            version: TARGET.to_owned(),
            restarts_by: u64::MAX,
        };
        rollout.observed(machine, &written, 2).expect("observed");
    }
    assert_eq!(
        rollout.step(),
        Step::Await {
            wave: 1,
            until: u64::MAX
        }
    );
    rollout.elapsed(u64::MAX - 1);
    assert_eq!(halted(&rollout), Vec::new());
    rollout.elapsed(u64::MAX);
    assert_eq!(halted(&rollout).len(), 2);
}

/// Verifies: REQ-UPDATE-224. Technique: partition. Oracle: specification.
#[test]
fn a_report_its_record_could_not_hold_is_refused_and_changes_nothing() {
    let mut rollout = begun(Profile::Normal);
    let entries = rollout.record().entries.len();
    for (observation, said) in [
        (runs("yesterday", true, &[]), "yesterday"),
        (
            runs(BEFORE, true, &["time synchronised"]),
            "time synchronised",
        ),
        (runs(BEFORE, true, &["a,b"]), "a,b"),
        (runs(BEFORE, true, &["-"]), "-"),
        (
            Observation::Written {
                version: "soon".to_owned(),
                restarts_by: 0,
            },
            "soon",
        ),
        (
            Observation::Runs {
                version: BEFORE.to_owned(),
                settled: true,
                failing: BTreeSet::new(),
                fell_back_from: Some("before".to_owned()),
            },
            "before",
        ),
    ] {
        assert_eq!(
            rollout.observed("desk-1", &observation, 5),
            Err(Error::Unwritable(said.to_owned()))
        );
    }
    assert_eq!(rollout.record().entries.len(), entries);
    assert_eq!(
        Error::Unwritable("a,b".to_owned()).to_string(),
        "\"a,b\" cannot be kept in the rollout's record: a version is a build's moment, a claim a \
         name without space or comma"
    );
}

/// `rollout`'s course written down and taken up again, as by a driver
/// started anew.
fn taken_up(rollout: &Rollout) -> Rollout {
    let text = rollout.record().text();
    let record = record::read(text.as_bytes()).expect("a record");
    Rollout::continued(rollout.plan().clone(), &record).expect("taken up")
}

/// Verifies: REQ-UPDATE-224, REQ-UPDATE-216. Technique: state-transition. Oracle: specification.
#[test]
fn a_driver_started_again_takes_the_course_up_and_pushes_no_wave_twice() {
    let mut rollout = begun(Profile::Normal);
    rollout.pushed(100).expect("pushed");
    // The driver stops here and starts again from the plan and the record.
    let mut again = taken_up(&rollout);
    assert_eq!(again.record(), rollout.record());
    assert_eq!(
        again.step(),
        Step::Await {
            wave: 1,
            until: 100 + ARRIVAL
        }
    );
    // The wave's machines on the version: no deviation, and no push.
    arrive(&mut again, &["desk-1", "desk-3"], 200);
    assert_eq!(halted(&again), Vec::new());
    assert_eq!(again.pushed(300), Err(Error::NoPush));
    // Halted and acknowledged, the acknowledgement is kept too.
    again
        .observed("desk-1", &runs(OTHER, true, &[]), 400)
        .expect("observed");
    let found = deviations(&again);
    again.resume(&found, 500).expect("resumed");
    let mut third = taken_up(&again);
    assert_eq!(third.acknowledged(), found.as_slice());
    assert_eq!(
        third.step(),
        Step::Await {
            wave: 1,
            until: 500 + DAY
        }
    );
    third.elapsed(500 + DAY);
    see(&mut third, &["desk-2"], 500 + DAY);
    assert_eq!(pushing(&third), Some((2, vec!["desk-2".to_owned()])));
    // Polling that changes nothing keeps nothing.
    let entries = third.record().entries.len();
    see(&mut third, &["desk-2"], 600 + DAY);
    third.elapsed(700 + DAY);
    assert_eq!(third.record().entries.len(), entries);
}

/// Verifies: REQ-UPDATE-224. Technique: partition. Oracle: specification.
#[test]
fn a_record_of_another_plan_or_one_that_does_not_apply_is_refused() {
    let mut rollout = begun(Profile::Normal);
    rollout.pushed(100).expect("pushed");
    let record = rollout.record().clone();
    // Of another plan.
    let other = planned(Profile::Emergency);
    assert_eq!(
        Rollout::continued(other, &record).map(|_| ()),
        Err(Error::Foreign)
    );
    assert_eq!(
        Error::Foreign.to_string(),
        "the record is of another plan than the one it is taken up with"
    );
    // A push the course did not allow: before the canary was seen.
    let mut pushed_first = record.clone();
    pushed_first
        .entries
        .retain(|entry| matches!(entry, Entry::Pushed { .. }));
    assert_eq!(
        Rollout::continued(planned(Profile::Normal), &pushed_first).map(|_| ()),
        Err(Error::Replayed(1))
    );
    // An entry that changes nothing is no entry of a course.
    let mut twice = record.clone();
    let first = twice.entries[0].clone();
    twice.entries.insert(1, first);
    assert_eq!(
        Rollout::continued(planned(Profile::Normal), &twice).map(|_| ()),
        Err(Error::Replayed(2))
    );
    assert_eq!(
        Error::Replayed(2).to_string(),
        "entry 2 of the record does not apply to the course before it: it is no record of it"
    );
}

/// A course of every kind of entry: reports, a push, a person's act and
/// the time, and its record's text.
fn kept_course() -> (Rollout, String) {
    let mut rollout = begun(Profile::Normal);
    rollout.pushed(20).expect("pushed");
    // Unreached, a pushed machine changes nothing, and is kept as nothing.
    rollout
        .observed("desk-1", &Observation::Unreached, 60)
        .expect("observed");
    let written = Observation::Written {
        version: TARGET.to_owned(),
        restarts_by: 900,
    };
    rollout.observed("desk-3", &written, 70).expect("observed");
    rollout
        .observed("desk-1", &runs(TARGET, true, &["a:b"]), 80)
        .expect("observed");
    let found = deviations(&rollout);
    rollout.resume(&found, 100).expect("resumed");
    rollout.elapsed(900 + ARRIVAL);
    let plan = atomos_hexadecimal::encode(rollout.plan().digest());
    let text = format!(
        "atomos rollout record\nplan {plan}\nbegun 0\ndeadline {DEADLINE}\n\
         observed 0 desk-1 runs {BEFORE} settled yes failing - fell-back-from -\n\
         observed 0 desk-3 runs {BEFORE} settled yes failing - fell-back-from -\n\
         pushed 20\n\
         observed 70 desk-3 written {TARGET} restarts-by 900\n\
         observed 80 desk-1 runs {TARGET} settled yes failing a:b fell-back-from -\n\
         resumed 100\nacknowledged desk-1 since 80 claim-fails a:b\n\
         elapsed 4500\n"
    );
    (rollout, text)
}

/// Verifies: REQ-UPDATE-224. Technique: scenario. Oracle: specification.
#[test]
fn a_course_is_kept_in_its_one_text_and_read_back_as_itself() {
    let (rollout, text) = kept_course();
    assert_eq!(rollout.record().text(), text);
    assert_eq!(record::read(text.as_bytes()).as_ref(), Ok(rollout.record()));
    assert_eq!(halted(&rollout), one("desk-3", Kind::MissedArrival));
    // Taken up from it, time's passing included, the course is the same.
    let again = Rollout::continued(rollout.plan().clone(), rollout.record()).expect("taken up");
    assert_eq!(again.record(), rollout.record());
    assert_eq!(halted(&again), one("desk-3", Kind::MissedArrival));
    // Every kind of deviation a person may acknowledge reads back.
    let kinds = [
        Kind::FellBack {
            runs: BEFORE.to_owned(),
        },
        Kind::ClaimFails {
            claim: "a:b".to_owned(),
        },
        Kind::Unseen,
        Kind::MissedArrival,
        Kind::LateRestart { restarts_by: 7 },
        Kind::UnplannedVersion {
            runs: OTHER.to_owned(),
        },
    ];
    let mut every = rollout.record().clone();
    every.entries.push(Entry::Resumed {
        acknowledged: kinds
            .into_iter()
            .map(|kind| Deviation {
                machine: "desk-3".to_owned(),
                kind,
                since: 1,
            })
            .collect(),
        at: 5000,
    });
    every.entries.push(Entry::Observed {
        machine: "desk-2".to_owned(),
        observation: Observation::Runs {
            version: BEFORE.to_owned(),
            settled: false,
            failing: BTreeSet::from(["a:b".to_owned(), "c:d".to_owned()]),
            fell_back_from: Some(TARGET.to_owned()),
        },
        at: 5001,
    });
    every.entries.push(Entry::Observed {
        machine: "desk-2".to_owned(),
        observation: Observation::Unreached,
        at: 5002,
    });
    let written = every.text();
    assert!(
        written.ends_with("\nobserved 5002 desk-2 unreached\n"),
        "{written}"
    );
    assert_eq!(record::read(written.as_bytes()), Ok(every));
}

/// A record's text with its line `number` (counted from one) put
/// in place by `line`.
fn with_line(text: &str, number: usize, line: &str) -> String {
    let mut lines: Vec<&str> = text.lines().collect();
    lines[number - 1] = line;
    lines.join("\n") + "\n"
}

/// The number of the line a record's text is refused at.
fn record_refused_at(bytes: &str) -> usize {
    match record::read(bytes.as_bytes()) {
        Err(atomos_rollout::text::Error::Line { line, .. }) => line,
        other => panic!("{bytes}\nread as {other:?}"),
    }
}

/// Verifies: REQ-UPDATE-224. Technique: syntax. Oracle: specification.
#[test]
fn a_record_s_line_that_is_not_its_own_is_refused_by_its_number() {
    let (_, text) = kept_course();
    let upper = text
        .lines()
        .nth(1)
        .expect("line 2")
        .to_uppercase()
        .replace("PLAN", "plan");
    let cases = [
        (with_line(&text, 1, "atomos rollout"), 1),
        (with_line(&text, 2, &upper), 2),
        (with_line(&text, 2, "plan 00"), 2),
        (with_line(&text, 3, "begun -1"), 3),
        (with_line(&text, 4, "deadline soon"), 4),
        (with_line(&text, 7, "pushed now"), 7),
        (with_line(&text, 7, "pulled 20"), 7),
        (with_line(&text, 10, "resumed"), 10),
        (with_line(&text, 11, "elapsed 4500"), 11),
        (
            with_line(&text, 11, "acknowledged desk-1 at 80 claim-fails a:b"),
            11,
        ),
        (
            with_line(&text, 11, "acknowledged desk-1 since 80 claim-fails a,b"),
            11,
        ),
        (
            with_line(&text, 11, "acknowledged desk-1 since 80 fell-back then"),
            11,
        ),
        (
            with_line(&text, 11, "acknowledged desk-1 since 80 late-restart soon"),
            11,
        ),
        (
            with_line(
                &text,
                11,
                "acknowledged desk-1 since 80 unplanned-version then",
            ),
            11,
        ),
        (
            with_line(&text, 11, "acknowledged desk-1 since 80 forgotten"),
            11,
        ),
        // An acknowledgement of no act of a person.
        (
            with_line(&text, 7, "acknowledged desk-1 since 80 unseen"),
            7,
        ),
        (text.trim_end_matches('\n').to_owned(), 12),
    ];
    for (bytes, line) in cases {
        assert_eq!(record_refused_at(&bytes), line, "{bytes}");
    }
    assert_eq!(
        record::read(&[0xff]),
        Err(atomos_rollout::text::Error::Text)
    );
}

/// Verifies: REQ-UPDATE-224. Technique: syntax. Oracle: specification.
#[test]
fn an_observation_line_that_is_not_one_is_refused_by_its_number() {
    let (_, text) = kept_course();
    let lines = [
        "observed 0 Desk-1 unreached".to_owned(),
        "observed 00 desk-1 unreached".to_owned(),
        "observed 0 desk-1 runs then settled yes failing - fell-back-from -".to_owned(),
        format!("observed 0 desk-1 runs {BEFORE} settled maybe failing - fell-back-from -"),
        format!("observed 0 desk-1 runs {BEFORE} settled yes failing c:d,a:b fell-back-from -"),
        format!("observed 0 desk-1 runs {BEFORE} settled yes failing a:b,a:b fell-back-from -"),
        format!("observed 0 desk-1 runs {BEFORE} settled yes failing - fell-back-from then"),
        format!("observed 0 desk-1 written {TARGET} restarts-by later"),
        "observed 0 desk-1 asleep".to_owned(),
    ];
    for line in lines {
        let bytes = with_line(&text, 5, &line);
        assert_eq!(record_refused_at(&bytes), 5, "{bytes}");
    }
}

/// One thing a driver or the world does to a rollout, generated.
#[derive(Debug, Clone)]
enum Event {
    /// The driver pushes, where the step says to.
    Push,
    /// A machine, by its index among the plan's, reports.
    Report(usize, Observation),
    /// Time passes, by seconds.
    Pass(u64),
    /// A person acknowledges what the rollout is halted at.
    Acknowledge,
    /// The driver starts again, from the plan and the record.
    Restart,
}

/// A generated observation.
fn observations() -> impl Strategy<Value = Observation> {
    let version = prop_oneof![3 => Just(BEFORE), 3 => Just(TARGET), 1 => Just(OTHER)];
    let fell_back = prop_oneof![
        6 => Just(None),
        1 => Just(Some(TARGET)),
        1 => Just(Some(BEFORE)),
    ];
    prop_oneof![
        2 => Just(Observation::Unreached),
        6 => (
            version.clone(),
            any::<bool>(),
            proptest::collection::btree_set(prop_oneof![Just("a:b"), Just("c:d")], 0..2),
            fell_back,
        )
            .prop_map(|(version, settled, failing, fell_back)| Observation::Runs {
                version: version.to_owned(),
                settled,
                failing: failing.into_iter().map(str::to_owned).collect::<BTreeSet<_>>(),
                fell_back_from: fell_back.map(str::to_owned),
            }),
        1 => (version, prop_oneof![4 => 0..(2 * DAY), 1 => Just(u64::MAX)])
            .prop_map(|(version, restarts_by)| Observation::Written {
            version: version.to_owned(),
            restarts_by,
        }),
    ]
}

/// A generated event.
fn events() -> impl Strategy<Value = Event> {
    prop_oneof![
        3 => Just(Event::Push),
        8 => (0..64usize, observations())
            .prop_map(|(machine, observation)| Event::Report(machine, observation)),
        3 => prop_oneof![Just(60u64), Just(HOUR), Just(DAY), Just(8 * DAY)].prop_map(Event::Pass),
        1 => Just(Event::Acknowledge),
        1 => Just(Event::Restart),
    ]
}

/// The names of every machine `planned` names.
fn names(planned: &WavePlan) -> Vec<String> {
    planned
        .waves()
        .iter()
        .flat_map(|wave| &wave.machines)
        .chain(planned.already())
        .chain(planned.left().iter().map(|left| &left.member))
        .map(|member| member.machine.clone())
        .collect()
}

/// The deviation `observation` of `machine` is, judged here from the plan
/// and the waves pushed alone, where it is one of those this oracle knows:
/// a version the plan names for no machine; the plan's version on a machine
/// its wave did not push, or the version before on one that ran the plan's
/// already; a version written anywhere but by a pushed machine of the
/// plan's version; a fall-back from the plan's version recorded after the
/// push.
fn expected(
    planned: &WavePlan,
    pushed: &[usize],
    machine: &str,
    observation: &Observation,
) -> Option<Kind> {
    let (member, wave) = planned.member(machine).expect("a machine of the plan");
    let already = planned.already().contains(member);
    let reached = wave.is_some_and(|wave| pushed.contains(&(wave + 1)));
    let unplanned = |version: &str| Kind::UnplannedVersion {
        runs: version.to_owned(),
    };
    match observation {
        Observation::Unreached => None,
        Observation::Written { version, .. } => {
            (version != TARGET || !reached).then(|| unplanned(version))
        }
        Observation::Runs {
            version,
            fell_back_from,
            ..
        } => {
            if version == OTHER
                || (version == TARGET && !reached && !already)
                || (version == BEFORE && already)
            {
                Some(unplanned(version))
            } else if reached && fell_back_from.as_deref() == Some(TARGET) {
                Some(Kind::FellBack {
                    runs: version.clone(),
                })
            } else {
                None
            }
        }
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-UPDATE-224. Technique: property. Oracle: invariant.
    #[test]
    fn a_record_s_text_changed_in_one_byte_is_refused_or_read_as_its_one_text(
        at in any::<proptest::sample::Index>(),
        byte in any::<u8>(),
    ) {
        let (_, text) = kept_course();
        let mut bytes = text.into_bytes();
        let at = at.index(bytes.len());
        bytes[at] = byte;
        if let Ok(again) = record::read(&bytes) {
            let text = again.text();
            prop_assert_eq!(text.as_bytes(), bytes.as_slice());
        }
    }

    /// Verifies: REQ-UPDATE-216. Technique: property, state-transition. Oracle: specification.
    #[test]
    fn over_any_course_each_deviation_halts_until_acknowledged_and_each_wave_is_pushed_once(
        fleet in fleets(16),
        version in versions(),
        course in proptest::collection::vec(events(), 0..160),
    ) {
        let Ok(planned) = plan(&version, &fleet, Profile::Normal) else {
            return Ok(());
        };
        let names = names(&planned);
        let mut rollout = Rollout::new(planned.clone(), 0, DEADLINE);
        let mut now = 0u64;
        let mut pushed: Vec<usize> = Vec::new();
        for event in course {
            match event {
                Event::Push => {
                    if let Some((wave, machines)) = pushing(&rollout) {
                        let named: Vec<String> = planned.waves()[wave - 1]
                            .machines
                            .iter()
                            .map(|member| member.machine.clone())
                            .collect();
                        prop_assert_eq!(machines, named);
                        pushed.push(wave);
                        rollout.pushed(now).expect("a push the step named");
                    } else {
                        prop_assert_eq!(rollout.pushed(now), Err(Error::NoPush));
                    }
                }
                Event::Report(index, observation) => {
                    let machine = &names[index % names.len()];
                    let kind = expected(&planned, &pushed, machine, &observation);
                    rollout.observed(machine, &observation, now).expect("a machine of the plan");
                    if let Some(kind) = kind {
                        let known = |deviation: &Deviation| {
                            &deviation.machine == machine && deviation.kind == kind
                        };
                        let halted = halted(&rollout)
                            .iter()
                            .any(|(halted, deviated)| halted == machine && *deviated == kind);
                        let acknowledged = rollout.acknowledged().iter().any(known);
                        prop_assert!(
                            halted || acknowledged,
                            "{} reported {:?} and nothing halted",
                            machine,
                            observation
                        );
                    }
                }
                Event::Pass(seconds) => {
                    now += seconds;
                    rollout.elapsed(now);
                }
                Event::Acknowledge => {
                    let found = match rollout.step() {
                        Step::Halted(deviations) => deviations.to_vec(),
                        _ => Vec::new(),
                    };
                    if !found.is_empty() {
                        rollout.resume(&found, now).expect("every deviation acknowledged");
                    }
                }
                Event::Restart => {
                    let again = taken_up(&rollout);
                    prop_assert_eq!(again.step(), rollout.step());
                    prop_assert_eq!(again.record(), rollout.record());
                    prop_assert_eq!(again.acknowledged(), rollout.acknowledged());
                    rollout = again;
                }
            }
        }
        // The waves pushed are the plan's, in order, each once.
        let expected: Vec<usize> = (1..=pushed.len()).collect();
        prop_assert_eq!(pushed, expected);
    }
}
