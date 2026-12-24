// SPDX-License-Identifier: Apache-2.0

//! `encoding`: the graphics card's encoders against the processor's, and
//! the size estimator's error and time, with GStreamer's own elements
//! (row M22.224; convertdesign §10 and §11; measurement 0211's method).
//!
//! For each clip of the corpus's `sdr/` (three unless `--samples` says)
//! and each encoder of the table the machine has ([`crate::encoders`]):
//!
//! - **the truth**: the whole clip encoded at the encoder's constant
//!   quality, its stream's bytes counted, timed by the wall clock and the
//!   program's processor time, and the processor package's energy read by
//!   RAPL around it -- the package holds the graphics card of an Intel
//!   laptop's processor, so card and processor are weighed by one meter;
//! - **its quality**: XPSNR of the encoded stream against its source,
//!   both decoded on the processor ([`crate::xpsnr`]);
//! - **the estimates**: twelve warm windows of 2 s by the plain mean and
//!   four by the ratio estimator ([`crate::estimate`]), each window its own
//!   graph as the estimator would run it, their errors against the truth
//!   and their time;
//! - **the card at equal size**: where both sides encode a codec, the card
//!   again at a variable bit rate of 0.8 and 1.25 times the processor's,
//!   its XPSNR read at the processor's size on the logarithm of the size --
//!   the card's quality at equal size, against the processor's.
//!
//! The claim is held to convertdesign §11's estimate budgets for 1080p
//! H.264 on the machine's default H.264 encoder -- the card where it
//! encodes H.264, the processor where not (§11: "the card is the default
//! where it encodes the chosen codec"): the four-window figure within 2 s
//! and the twelve-window range within 10 s. The noise model (R22.7): each
//! clip is one draw of the estimate's time on the machine, and a budget
//! holds only where every clip's time is within it -- the largest of `n`
//! draws, which a further clip exceeds with a chance of `1 / (n + 1)`.
//! Everything else is recorded for the measurement the catalogue and the
//! estimator read.

use atomos_hardware_harness::record::{Measure, Record, Unit, Verdict};

use super::{
    Bench, Clip, Error, clips, limit, millidecibels, nanoseconds, no_clips, per_minute, realtime,
    record,
};
use crate::command::{Claim, Settings};
use crate::encoders::{Codec, Encoder, Rate, Side, Table};
use crate::estimate::{self, FULL, QUICK, Spread};
use crate::graph::{self, Encoding, Job, Measured};

/// The clips encoded where `--samples` says nothing: one of each of
/// measurement 0211's three films.
pub const CLIPS: u32 = 3;

/// The four-window figure's budget, in nanoseconds: 2 s (convertdesign
/// §11).
pub const QUICK_BUDGET: u64 = 2_000_000_000;

/// The twelve-window range's budget, in nanoseconds: 10 s.
pub const FULL_BUDGET: u64 = 10_000_000_000;

/// The card's two rates for the comparison at equal size, in hundredths
/// of the processor's.
pub const EQUAL_SIZE_RATES: [u64; 2] = [80, 125];

/// An estimate's error against the truth and the time it took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Estimate {
    /// `estimate / truth - 1`, in thousandths.
    pub error: i64,
    /// The windows' graphs' wall time, end to end.
    pub time: u64,
}

/// One encoder on one clip.
#[derive(Debug, Clone, PartialEq)]
pub struct Case {
    /// The clip's number, from 1.
    pub clip: usize,
    /// What it encoded.
    pub codec: Codec,
    /// Who.
    pub side: Side,
    /// The clip's length, in nanoseconds.
    pub duration: u64,
    /// The clip's frame height.
    pub lines: u32,
    /// The whole clip encoded.
    pub truth: Measured,
    /// Its XPSNR, luma, in decibels.
    pub xpsnr: f64,
    /// Twelve windows by the mean.
    pub full: Option<Estimate>,
    /// Four windows by the ratio.
    pub quick: Option<Estimate>,
    /// The card's XPSNR read at the processor's size, beside the
    /// processor's own, where both encode the codec.
    pub at_equal_size: Option<EqualSize>,
}

/// The card's quality against the processor's at the processor's size.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EqualSize {
    /// The card's XPSNR there, luma, in decibels.
    pub card: f64,
    /// The processor's.
    pub processor: f64,
}

/// The claim asked of the machine with `table`'s elements.
#[must_use]
pub fn run(bench: &Bench<'_>, settings: &Settings) -> Record {
    let wanted = usize::try_from(settings.samples.unwrap_or(CLIPS)).unwrap_or(usize::MAX);
    let clips: Vec<_> = clips(settings, "sdr").into_iter().take(wanted).collect();
    if clips.is_empty() {
        return no_clips(Claim::Encoding, settings, "sdr");
    }
    let mut evidence = Vec::new();
    let present: Vec<(Encoder, String)> = bench
        .table
        .encoders
        .iter()
        .filter_map(|encoder| match graph::found(encoder.factories) {
            Ok(factory) => Some((*encoder, factory)),
            Err(error) => {
                evidence.push(format!(
                    "{} {}: not measured, {}",
                    encoder.codec.word(),
                    encoder.side.word(),
                    atomos_error::said(&error)
                ));
                None
            }
        })
        .collect();
    let rivals: Vec<(Encoder, String)> = present
        .iter()
        .filter(|(encoder, _)| encoder.side == Side::Card)
        .cloned()
        .collect();
    let mut cases = Vec::new();
    let mut troubles = Vec::new();
    for (index, path) in clips.iter().enumerate() {
        let number = index + 1;
        let facts = match graph::facts(path, limit(0)) {
            Ok(facts) => facts,
            Err(error) => {
                troubles.push(format!(
                    "clip {number} not read: {}",
                    atomos_error::said(&error)
                ));
                continue;
            }
        };
        evidence.push(format!(
            "clip {number}: {}, {} {} x {} at {}/{} frames a second, {} ms, {} packets",
            path.file_name().map_or_default(|n| n.to_string_lossy()),
            facts.codec.word(),
            facts.width,
            facts.height,
            facts.rate.0,
            facts.rate.1,
            facts.duration / 1_000_000,
            facts.packets.len()
        ));
        let clip = Clip {
            path,
            facts: &facts,
            number,
        };
        let mut of_clip = Vec::new();
        for (encoder, factory) in ordered(&present, number) {
            match case(bench, &clip, *encoder, factory) {
                Ok(case) => of_clip.push(case),
                Err(error) => troubles.push(format!(
                    "clip {number}, {} {} ({factory}): {}",
                    encoder.codec.word(),
                    encoder.side.word(),
                    atomos_error::said(&error)
                )),
            }
        }
        troubles.extend(
            compared(bench, &clip, &mut of_clip, &rivals)
                .into_iter()
                .map(|why| format!("clip {number}, {why}")),
        );
        cases.extend(of_clip);
    }
    judged(bench.table, &present, &cases, troubles, evidence)
}

/// The encoders in the order clip `number` runs them: the card and the
/// processor of a codec run one after the other, so a package warmed by
/// the first slows the second, and every other clip takes them the other
/// way round.
#[must_use]
pub fn ordered<T>(encoders: &[T], number: usize) -> Vec<&T> {
    if number.is_multiple_of(2) {
        encoders.iter().rev().collect()
    } else {
        encoders.iter().collect()
    }
}

/// One encoder on one clip: the truth, its quality, its estimates.
///
/// # Errors
///
/// [`Error`] where a graph fails, or the encoder offers no
/// constant-quality mode.
pub fn case(
    bench: &Bench<'_>,
    clip: &Clip<'_>,
    encoder: Encoder,
    factory: &str,
) -> Result<Case, Error> {
    let facts = clip.facts;
    let modes = graph::rate_modes(factory)?;
    let settings = encoder
        .settings(Rate::Quality, &modes)
        .ok_or_else(|| Error::NoQualityMode {
            factory: factory.to_owned(),
            modes: modes.clone(),
        })?;
    let output = bench.scratch.join(format!(
        "{}-{}-{}.mkv",
        clip.number,
        encoder.codec.word(),
        encoder.side.word()
    ));
    let job = Job {
        path: clip.path,
        facts,
        worker: bench.table.worker(encoder.side),
        encoder: Some(Encoding {
            factory: factory.to_owned(),
            codec: encoder.codec,
            settings,
        }),
        size: None,
        converter: Vec::new(),
        window: None,
        output: Some(&output),
    };
    let budget = limit(facts.duration);
    let truth = graph::measured(bench.machine, &job, budget)?;
    let quality = graph::judged(
        bench.table.worker(Side::Processor),
        clip.path,
        facts,
        &output,
        encoder.codec,
        (facts.width, facts.height),
        graph::FRAME_WAIT,
    );
    let _ = std::fs::remove_file(&output);
    let (xpsnr, _) = quality?;
    let windowed = |k: u32| -> Result<Option<(Vec<u64>, u64, u64)>, Error> {
        let windows = estimate::windows(facts.duration, k);
        if windows.is_empty() {
            return Ok(None);
        }
        let (mut bytes, mut time, mut source) = (Vec::new(), 0, 0);
        for window in windows {
            let run = Job {
                window: Some(window),
                output: None,
                ..job.clone()
            };
            let measured = graph::measured(bench.machine, &run, budget)?;
            let presented = facts.frames_between(window.start, window.end);
            if measured.frames != presented {
                return Err(Error::WindowFrames {
                    start: window.start / 1_000_000,
                    encoded: measured.frames,
                    presented,
                });
            }
            bytes.push(measured.bytes);
            time += measured.wall;
            source += facts.bytes_between(window.start, window.end);
        }
        Ok(Some((bytes, time, source)))
    };
    let source_total: u64 = facts.packets.iter().map(|(_, bytes)| bytes).sum();
    let full = windowed(FULL)?.and_then(|(bytes, time, _)| {
        let error = estimate::error(estimate::mean(&bytes, facts.duration)?, truth.bytes)?;
        Some(Estimate { error, time })
    });
    let quick = windowed(QUICK)?.and_then(|(bytes, time, source)| {
        let error = estimate::error(estimate::ratio(&bytes, source, source_total)?, truth.bytes)?;
        Some(Estimate { error, time })
    });
    Ok(Case {
        clip: clip.number,
        codec: encoder.codec,
        side: encoder.side,
        duration: facts.duration,
        lines: facts.height,
        truth,
        xpsnr: xpsnr[0],
        full,
        quick,
        at_equal_size: None,
    })
}

/// Each of `rivals` -- the card's encoders -- read at the size of the
/// processor's case of its codec among `cases`, its reading kept with its
/// own case: what could not be compared, a sentence each.
pub fn compared(
    bench: &Bench<'_>,
    clip: &Clip<'_>,
    cases: &mut [Case],
    rivals: &[(Encoder, String)],
) -> Vec<String> {
    let mut troubles = Vec::new();
    for (rival, factory) in rivals {
        let Some(processor) = cases
            .iter()
            .find(|c| c.codec == rival.codec && c.side == Side::Processor)
            .cloned()
        else {
            continue;
        };
        // A rival whose own case failed has no figure to read beside.
        let own = |c: &Case| c.codec == rival.codec && c.side == rival.side;
        if !cases.iter().any(own) {
            continue;
        }
        match equal_size(bench, clip, (*rival, factory), &processor) {
            Ok(card) => cases.iter_mut().filter(|c| own(c)).for_each(|case| {
                case.at_equal_size = Some(EqualSize {
                    card,
                    processor: processor.xpsnr,
                });
            }),
            Err(error) => troubles.push(format!(
                "{} {} ({factory}) at the processor's size: {}",
                rival.codec.word(),
                rival.side.word(),
                atomos_error::said(&error)
            )),
        }
    }
    troubles
}

/// `rival`'s XPSNR at the processor's size: two encodes at rates around
/// it, read on the logarithm of the size.
fn equal_size(
    bench: &Bench<'_>,
    clip: &Clip<'_>,
    (rival, factory): (Encoder, &str),
    processor: &Case,
) -> Result<f64, Error> {
    let facts = clip.facts;
    let modes = graph::rate_modes(factory)?;
    let kilobits = processor.truth.bytes.saturating_mul(8_000_000) / facts.duration.max(1);
    let point = |share: u64| -> Result<(u64, f64), Error> {
        let rate = u32::try_from(kilobits * share / 100)
            .unwrap_or(u32::MAX)
            .max(1);
        let settings = rival
            .settings(Rate::Kilobits(rate), &modes)
            .ok_or_else(|| Error::NoRateMode {
                factory: factory.to_owned(),
                modes: modes.clone(),
            })?;
        let output = bench.scratch.join(format!(
            "{}-{}-{}-{share}.mkv",
            clip.number,
            rival.codec.word(),
            rival.side.word()
        ));
        let job = Job {
            path: clip.path,
            facts,
            worker: bench.table.worker(rival.side),
            encoder: Some(Encoding {
                factory: factory.to_owned(),
                codec: rival.codec,
                settings,
            }),
            size: None,
            converter: Vec::new(),
            window: None,
            output: Some(&output),
        };
        let quality =
            graph::measured(bench.machine, &job, limit(facts.duration)).and_then(|truth| {
                graph::judged(
                    bench.table.worker(Side::Processor),
                    clip.path,
                    facts,
                    &output,
                    rival.codec,
                    (facts.width, facts.height),
                    graph::FRAME_WAIT,
                )
                .map(|(xpsnr, _)| (truth.bytes, xpsnr[0]))
            });
        let _ = std::fs::remove_file(&output);
        Ok(quality?)
    };
    let low = point(EQUAL_SIZE_RATES[0])?;
    let high = point(EQUAL_SIZE_RATES[1])?;
    estimate::at_size(processor.truth.bytes, low, high).ok_or(Error::OneSize(low.0))
}

/// The side whose encoder of `codec` is the default among `present`, the
/// encoders the machine has: the card where it has one (§11: "the card is
/// the default where it encodes the chosen codec"), else the processor.
/// Which encoders measured well does not choose it: a card whose graphs
/// fail stays the default, and its budgets are not met.
#[must_use]
pub fn default_side(present: &[(Encoder, String)], codec: Codec) -> Option<Side> {
    [Side::Card, Side::Processor].into_iter().find(|side| {
        present
            .iter()
            .any(|(encoder, _)| encoder.codec == codec && encoder.side == *side)
    })
}

/// The record of `cases`, measured by `present` -- each encoder the
/// machine has, with the factory that stood for it: each encoder named by
/// its factory, each case's figures, each encoder's and each family's
/// summary, and the verdict of §11's budgets.
#[must_use]
pub fn judged(
    table: &Table,
    present: &[(Encoder, String)],
    cases: &[Case],
    troubles: Vec<String>,
    mut evidence: Vec<String>,
) -> Record {
    let (delivered, lines) = (table.delivered, table.budget_lines);
    let mut measures = Vec::new();
    evidence.extend(present.iter().map(|(encoder, factory)| {
        format!(
            "{} {}: measured by {factory}",
            encoder.codec.word(),
            encoder.side.word()
        )
    }));
    let budgeted;
    if let Some(side) = default_side(present, delivered) {
        let of = |pick: fn(&Case) -> Option<Estimate>| -> Vec<u64> {
            cases
                .iter()
                .filter(|c| c.codec == delivered && c.side == side && c.lines >= lines)
                .filter_map(|c| pick(c).map(|estimate| estimate.time))
                .collect()
        };
        let full = of(|c| c.full);
        let quick = of(|c| c.quick);
        let mut budgets = Vec::new();
        for (name, times, budget) in [
            ("estimate-12-time-max", &full, FULL_BUDGET),
            ("estimate-4-time-max", &quick, QUICK_BUDGET),
        ] {
            if let Some(slowest) = times.iter().max() {
                measures.push(nanoseconds(name, *slowest));
                let held = *slowest <= budget;
                budgets.push(held);
                evidence.push(format!(
                    "{name}: {} on the {} (the default where it encodes), the slowest of {} clips {} ms against {} ms: {}",
                    delivered.word(),
                    side.word(),
                    times.len(),
                    slowest / 1_000_000,
                    budget / 1_000_000,
                    if held { "within" } else { "over" }
                ));
            }
        }
        budgeted = if budgets.is_empty() {
            evidence.push(format!(
                "no {} estimate on the {} (the default where it encodes) of a clip of at least {lines} lines was made, so §11's budgets were not met",
                delivered.word(),
                side.word()
            ));
            Verdict::Unmet
        } else if budgets.iter().all(|held| *held) {
            Verdict::Held
        } else {
            Verdict::Failed
        };
    } else {
        budgeted = Verdict::Unmet;
        evidence.push(format!(
            "the machine has no {} encoder, so §11's budgets were not asked",
            delivered.word()
        ));
    }
    for case in cases {
        measures.extend(case_measures(case));
        evidence.extend(case.truth.missing.iter().map(|why| {
            format!(
                "clip {}, {} {}: {why}",
                case.clip,
                case.codec.word(),
                case.side.word()
            )
        }));
    }
    for codec in Codec::ALL {
        for side in Side::ALL {
            let of: Vec<&Case> = cases
                .iter()
                .filter(|c| c.codec == codec && c.side == side)
                .collect();
            if !of.is_empty() {
                measures.extend(summary(&format!("{}-{}", codec.word(), side.word()), &of));
            }
        }
    }
    for (family, codecs) in [
        ("h264-like", &[Codec::H264, Codec::Hevc][..]),
        ("av1", &[Codec::Av1][..]),
    ] {
        let of: Vec<&Case> = cases.iter().filter(|c| codecs.contains(&c.codec)).collect();
        measures.extend(errors(family, &of));
    }
    let verdict = if !troubles.is_empty() && budgeted != Verdict::Failed {
        Verdict::Invalid
    } else {
        budgeted
    };
    evidence.extend(troubles);
    record(Claim::Encoding, verdict, measures, evidence)
}

/// One case's figures, named `<codec>-<side>-<clip>-<figure>`.
fn case_measures(case: &Case) -> Vec<Measure> {
    let name = |what: &str| {
        format!(
            "{}-{}-{}-{what}",
            case.codec.word(),
            case.side.word(),
            case.clip
        )
    };
    let mut out = vec![
        Measure::new(
            &name("bytes"),
            i64::try_from(case.truth.bytes).unwrap_or(i64::MAX),
            Unit::Bytes,
        ),
        Measure::new(
            &name("realtime"),
            realtime(case.duration, case.truth.wall),
            Unit::PerMille,
        ),
    ];
    if let Some(time) = case.truth.processor {
        out.push(nanoseconds(&name("processor-time"), time));
    }
    if let Some(energy) = case.truth.energy {
        out.push(Measure::new(
            &name("energy-per-minute"),
            per_minute(energy, case.duration),
            Unit::Millijoules,
        ));
    }
    out.push(Measure::new(
        &name("xpsnr-y"),
        millidecibels(case.xpsnr),
        Unit::Millidecibels,
    ));
    for (k, estimate) in [(FULL, case.full), (QUICK, case.quick)] {
        if let Some(estimate) = estimate {
            out.push(Measure::new(
                &name(&format!("estimate-{k}-error")),
                estimate.error,
                Unit::PerMille,
            ));
            out.push(nanoseconds(
                &name(&format!("estimate-{k}-time")),
                estimate.time,
            ));
        }
    }
    if let Some(at) = case.at_equal_size {
        out.push(Measure::new(
            &name("xpsnr-y-at-processor-size"),
            millidecibels(at.card),
            Unit::Millidecibels,
        ));
    }
    out
}

/// An encoder's medians over its clips, and its estimates' spread and
/// slowest times.
fn summary(prefix: &str, cases: &[&Case]) -> Vec<Measure> {
    let median = |values: Vec<i64>| estimate::median(&values);
    let mut out = Vec::new();
    let mut push = |what: &str, value: Option<i64>, unit: Unit| {
        if let Some(value) = value {
            out.push(Measure::new(&format!("{prefix}-{what}"), value, unit));
        }
    };
    push(
        "realtime",
        median(
            cases
                .iter()
                .map(|c| realtime(c.duration, c.truth.wall))
                .collect(),
        ),
        Unit::PerMille,
    );
    push(
        "energy-per-minute",
        median(
            cases
                .iter()
                .filter_map(|c| c.truth.energy.map(|energy| per_minute(energy, c.duration)))
                .collect(),
        ),
        Unit::Millijoules,
    );
    push(
        "processor-time-per-minute",
        median(
            cases
                .iter()
                .filter_map(|c| Some(per_minute(c.truth.processor? / 1_000, c.duration)))
                .collect(),
        ),
        Unit::Milliseconds,
    );
    push(
        "xpsnr-y",
        median(cases.iter().map(|c| millidecibels(c.xpsnr)).collect()),
        Unit::Millidecibels,
    );
    push(
        "xpsnr-y-delta-at-equal-size",
        median(
            cases
                .iter()
                .filter_map(|c| {
                    let at = c.at_equal_size?;
                    Some(millidecibels(at.card) - millidecibels(at.processor))
                })
                .collect(),
        ),
        Unit::Millidecibels,
    );
    for (k, pick) in [
        (FULL, (|c: &Case| c.full) as fn(&Case) -> Option<Estimate>),
        (QUICK, |c: &Case| c.quick),
    ] {
        push(
            &format!("estimate-{k}-time-max"),
            cases
                .iter()
                .filter_map(|c| {
                    pick(c).map(|estimate| i64::try_from(estimate.time).unwrap_or(i64::MAX))
                })
                .max(),
            Unit::Nanoseconds,
        );
    }
    out.extend(errors(prefix, cases));
    out
}

/// The spread of the estimates' errors over `cases`, `<prefix>-estimate-
/// <k>-error-<median|p90|max|bias>`.
fn errors(prefix: &str, cases: &[&Case]) -> Vec<Measure> {
    let mut out = Vec::new();
    for (k, pick) in [
        (FULL, (|c: &Case| c.full) as fn(&Case) -> Option<Estimate>),
        (QUICK, |c: &Case| c.quick),
    ] {
        let errors: Vec<i64> = cases
            .iter()
            .filter_map(|c| pick(c).map(|estimate| estimate.error))
            .collect();
        if let Some(Spread {
            median,
            p90,
            max,
            bias,
        }) = estimate::spread(&errors)
        {
            for (what, value) in [
                ("median", median),
                ("p90", p90),
                ("max", max),
                ("bias", bias),
            ] {
                out.push(Measure::new(
                    &format!("{prefix}-estimate-{k}-error-{what}"),
                    value,
                    Unit::PerMille,
                ));
            }
        }
    }
    out
}
