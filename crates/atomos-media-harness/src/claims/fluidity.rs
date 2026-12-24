// SPDX-License-Identifier: Apache-2.0

//! `encode-fluidity`: the compositor drops no frame while a 4K software
//! encode runs (R22.12, FL-3; row M22.224; convertdesign §11's fluidity
//! budget).
//!
//! The hardware harness's `overview` claim -- the overview opened by a
//! uinput keyboard and judged by the fluidity harness with dropped frames
//! gated (decision 0225) -- asked first on the machine at rest, then once
//! under each software encoder the machine has (x264, x265, SVT-AV1), each
//! encoding the corpus's first `sdr/` clip scaled to 3840 x 2160 for as
//! long as the overview's runs take. The encode runs at normal priority in
//! the harness's own unit, with the same processor weight as the person's
//! session: a harder case than the converting worker's lower weight
//! (convertdesign §8.5), so that a load that drops nothing here drops
//! nothing there.
//!
//! The claim holds where no loaded run dropped a frame; it fails where one
//! did. The run at rest is the baseline: a frame it drops too is the
//! shell's, not the load's, and the record says both.

use atomos_hardware_harness::claims::animation::{self, Animation};
use atomos_hardware_harness::command::Settings as HarnessSettings;
use atomos_hardware_harness::record::{Measure, Record, Unit, Verdict};

use super::{Bench, clips, limit, no_clips, record};
use crate::command::{Claim, Settings};
use crate::encoders::{Rate, Side};
use crate::graph::{self, Encoding, Job};

/// The load's frame: UHD.
pub const LOAD_SIZE: (u32, u32) = (3840, 2160);

/// The measure the overview's record counts its dropped frames by.
pub const DROPPED: &str = "dropped";

/// What a load says where its encoder gave no frame in time.
pub const NO_FRAME: &str = "the encode gave no frame within its time";

/// The claim asked of the machine with `bench`'s elements.
#[must_use]
pub fn run(bench: &Bench<'_>, settings: &Settings) -> Record {
    let Some(clip) = clips(settings, "sdr").into_iter().next() else {
        return no_clips(Claim::EncodeFluidity, settings, "sdr");
    };
    let facts = match graph::facts(&clip, limit(0)) {
        Ok(facts) => facts,
        Err(error) => {
            return record(
                Claim::EncodeFluidity,
                Verdict::Invalid,
                Vec::new(),
                vec![format!(
                    "the load's clip was not read: {}",
                    atomos_error::said(&error)
                )],
            );
        }
    };
    let asked = HarnessSettings {
        samples: settings.samples,
        ..HarnessSettings::default()
    };
    let machine = bench.machine;
    let overview = || animation::run(Animation::Overview, machine, &asked);
    let baseline = overview();
    let processor = bench.table.worker(Side::Processor);
    let software = bench
        .table
        .encoders
        .iter()
        .filter(|encoder| encoder.side == Side::Processor)
        .filter_map(|encoder| {
            let factory = graph::found(encoder.factories).ok()?;
            Some((*encoder, encoder.settings(Rate::Quality, &[])?, factory))
        });
    let mut loads = Vec::new();
    for (encoder, settings, factory) in software {
        let job = Job {
            path: &clip,
            facts: &facts,
            worker: processor,
            encoder: Some(Encoding {
                factory: factory.clone(),
                codec: encoder.codec,
                settings,
            }),
            size: Some(LOAD_SIZE),
            converter: Vec::new(),
            window: None,
            output: None,
        };
        let loaded = match graph::start(machine, &job, limit(facts.duration)) {
            Ok(running) => {
                let producing = running.producing(limit(0));
                let judged = producing.then(overview);
                // A load that ended or failed while the overview ran did
                // not load all of it.
                let cut = running.cut_short();
                let measured = running.stopped(machine);
                Load {
                    factory,
                    record: judged,
                    frames: measured.frames,
                    wall: measured.wall,
                    energy: measured.energy,
                    missing: measured.missing,
                    trouble: trouble(producing, cut),
                }
            }
            Err(error) => Load {
                factory,
                record: None,
                frames: 0,
                wall: 0,
                energy: None,
                missing: Vec::new(),
                trouble: Some(atomos_error::said(&error)),
            },
        };
        loads.push(loaded);
    }
    judged(&baseline, &loads)
}

/// Why a load did not load the whole overview: it gave no frame in time,
/// or it ended before the overview did (`cut`); none where it ran
/// throughout.
#[must_use]
pub fn trouble(producing: bool, cut: Option<String>) -> Option<String> {
    if producing {
        cut
    } else {
        Some(NO_FRAME.to_owned())
    }
}

/// One loaded run: the encoder, the overview's record under it, and what
/// the encode did meanwhile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Load {
    /// The encoder's factory.
    pub factory: String,
    /// The overview's record under the load; none where the load did not
    /// run.
    pub record: Option<Record>,
    /// Frames the encode made.
    pub frames: u64,
    /// For how long, in nanoseconds.
    pub wall: u64,
    /// The package's energy meanwhile, in microjoules.
    pub energy: Option<u64>,
    /// What the encode's figures lack, and why: a sentence each.
    pub missing: Vec<String>,
    /// Why the load did not run, where it did not.
    pub trouble: Option<String>,
}

/// The dropped frames a record of the overview counts.
fn dropped(record: &Record) -> Option<i64> {
    record
        .measures
        .iter()
        .find(|measure| measure.name == DROPPED)
        .map(|measure| measure.value)
}

/// The claim's record from the overview at rest and under each load.
#[must_use]
pub fn judged(baseline: &Record, loads: &[Load]) -> Record {
    let mut measures = Vec::new();
    let mut evidence = vec![format!(
        "at rest the overview's claim was {}: {}",
        baseline.verdict.word(),
        baseline.evidence.join("; ")
    )];
    if let Some(value) = dropped(baseline) {
        measures.push(Measure::new("baseline-dropped", value, Unit::Count));
    }
    let mut verdicts = Vec::new();
    let mut most: Option<i64> = None;
    for load in loads {
        evidence.extend(
            load.missing
                .iter()
                .map(|why| format!("under {}: {why}", load.factory)),
        );
        let name = |what: &str| format!("{}-{what}", load.factory);
        if load.wall > 0 {
            measures.push(Measure::new(
                &name("load-frames-per-second"),
                i64::try_from(u128::from(load.frames) * 1_000_000_000_000 / u128::from(load.wall))
                    .unwrap_or(i64::MAX),
                Unit::PerMille,
            ));
            if let Some(energy) = load.energy {
                measures.push(Measure::new(
                    &name("package-power"),
                    i64::try_from(u128::from(energy) * 1_000_000 / u128::from(load.wall))
                        .unwrap_or(i64::MAX),
                    Unit::Milliwatts,
                ));
            }
        }
        match (&load.record, &load.trouble) {
            (Some(record), trouble) => {
                if let Some(value) = dropped(record) {
                    measures.push(Measure::new(&name(DROPPED), value, Unit::Count));
                    most = Some(most.map_or(value, |m| m.max(value)));
                }
                evidence.push(format!(
                    "under {} at 3840 x 2160 the overview's claim was {}: {}",
                    load.factory,
                    record.verdict.word(),
                    record.evidence.join("; ")
                ));
                // A frame dropped under part of the load is a failure; a
                // run that held under part of it proves nothing.
                verdicts.push(match trouble {
                    Some(why) if record.verdict != Verdict::Failed => {
                        evidence.push(format!(
                            "{} stopped loading the machine before the overview ended: {why}",
                            load.factory
                        ));
                        Verdict::Invalid
                    }
                    _ => record.verdict,
                });
            }
            (None, trouble) => {
                verdicts.push(Verdict::Invalid);
                evidence.push(format!(
                    "{} did not load the machine: {}",
                    load.factory,
                    trouble.as_deref().unwrap_or("no record")
                ));
            }
        }
    }
    if let Some(value) = most {
        measures.insert(0, Measure::new(DROPPED, value, Unit::Count));
    }
    let verdict = if verdicts.is_empty() {
        evidence.push("the machine has no software encoder to load it with".to_owned());
        Verdict::Unmet
    } else if verdicts.contains(&Verdict::Failed) {
        Verdict::Failed
    } else if verdicts.contains(&Verdict::Invalid) {
        Verdict::Invalid
    } else if verdicts.contains(&Verdict::Unmet) {
        Verdict::Unmet
    } else {
        Verdict::Held
    };
    record(Claim::EncodeFluidity, verdict, measures, evidence)
}

#[cfg(test)]
mod tests {
    use atomos_hardware_harness::record::{Measure, Record, Unit, Verdict};

    use super::{Load, NO_FRAME, judged, trouble};

    fn overview(verdict: Verdict, dropped: i64) -> Record {
        Record {
            claim: "overview".to_owned(),
            requirements: Vec::new(),
            verdict,
            measures: vec![Measure::new("dropped", dropped, Unit::Count)],
            evidence: vec![format!("{dropped} dropped")],
        }
    }

    fn load(factory: &str, record: Option<Record>) -> Load {
        Load {
            factory: factory.to_owned(),
            trouble: record.is_none().then(|| "refused".to_owned()),
            record,
            frames: 300,
            wall: 60_000_000_000,
            energy: Some(1_500_000_000),
            missing: Vec::new(),
        }
    }

    fn value(record: &Record, name: &str) -> Option<i64> {
        record
            .measures
            .iter()
            .find(|m| m.name == name)
            .map(|m| m.value)
    }

    /// A load gave its first frame or not, and ran to the overview's end
    /// or not (decision table).
    #[test]
    fn a_load_that_did_not_run_throughout_is_said() {
        assert_eq!(trouble(true, None), None);
        assert_eq!(
            trouble(true, Some("its stream ended".to_owned())).as_deref(),
            Some("its stream ended")
        );
        assert_eq!(trouble(false, None).as_deref(), Some(NO_FRAME));
    }

    /// Every loaded run without a drop holds the claim; the headline is
    /// the most any load dropped, the load's rate and power beside it
    /// (state partition: held, failed, invalid, unmet).
    #[test]
    fn the_claim_holds_where_no_load_dropped_a_frame() {
        let rest = overview(Verdict::Held, 0);
        let held = judged(
            &rest,
            &[
                load("x264enc", Some(overview(Verdict::Held, 0))),
                load("svtav1enc", Some(overview(Verdict::Held, 0))),
            ],
        );
        assert_eq!(held.verdict, Verdict::Held, "{held:?}");
        assert_eq!(held.measures[0], Measure::new("dropped", 0, Unit::Count));
        assert_eq!(value(&held, "x264enc-load-frames-per-second"), Some(5_000));
        assert_eq!(value(&held, "svtav1enc-package-power"), Some(25_000));
        assert_eq!(value(&held, "baseline-dropped"), Some(0));
        // A load whose energy was not read has no power, and says why.
        let unmetered = judged(
            &rest,
            &[Load {
                energy: None,
                missing: vec!["the package's energy was not read: no RAPL".to_owned()],
                ..load("x264enc", Some(overview(Verdict::Held, 0)))
            }],
        );
        assert_eq!(value(&unmetered, "x264enc-package-power"), None);
        assert!(
            unmetered
                .evidence
                .contains(&"under x264enc: the package's energy was not read: no RAPL".to_owned()),
            "{unmetered:?}"
        );

        let failed = judged(
            &rest,
            &[
                load("x264enc", Some(overview(Verdict::Held, 0))),
                load("x265enc", Some(overview(Verdict::Failed, 3))),
            ],
        );
        assert_eq!(failed.verdict, Verdict::Failed);
        assert_eq!(value(&failed, "dropped"), Some(3));

        let invalid = judged(&rest, &[load("x264enc", None)]);
        assert_eq!(invalid.verdict, Verdict::Invalid);
        assert!(
            invalid
                .evidence
                .iter()
                .any(|line| line == "x264enc did not load the machine: refused")
        );

        // A load that ended while the overview ran: a hold under part of
        // it is invalid, a drop under part of it still a failure.
        let cut = |verdict, dropped| Load {
            trouble: Some("its stream ended".to_owned()),
            ..load("x264enc", Some(overview(verdict, dropped)))
        };
        let partial = judged(&rest, &[cut(Verdict::Held, 0)]);
        assert_eq!(partial.verdict, Verdict::Invalid);
        assert!(partial.evidence.iter().any(|line| line
            == "x264enc stopped loading the machine before the overview ended: its stream ended"));
        assert_eq!(
            judged(&rest, &[cut(Verdict::Failed, 2)]).verdict,
            Verdict::Failed
        );

        let unmet = judged(&rest, &[load("x264enc", Some(overview(Verdict::Unmet, 0)))]);
        assert_eq!(unmet.verdict, Verdict::Unmet);
        let none = judged(&rest, &[]);
        assert_eq!(none.verdict, Verdict::Unmet);
    }
}
