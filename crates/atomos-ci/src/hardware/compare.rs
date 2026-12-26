// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask hardware compare`: one desktop's records held against
//! another's -- atomos against GNOME's frozen ones (roadmap M22.353,
//! measurement 0337) -- figure by figure, by the rule measurement 0337
//! fixed before the first run.
//!
//! Each figure of [`FIGURES`] that both trends hold for a claim -- for a
//! kind of run, where a claim has two: `suspend` with its wakes held for
//! the tone apart from `suspend` without ([`kind`]) -- is compared by the
//! bench's statistic, never a second one ([`crate::bench::
//! statistics`]): the Hodges-Lehmann estimate of the candidate over the
//! reference, bounded by the exact Mann-Whitney interval at [`CONFIDENCE`],
//! in the logarithm for every figure but the frames dropped, which are
//! counts mostly nought and are compared on their own scale. Where a
//! second trend of the candidate's image is given (`--again`, the day's
//! A B A: atomos, GNOME, atomos), the candidate's two trends are compared
//! together, so that a drift in step with the time cancels, and with each
//! other: how far apart they are is the day's own noise. Against the
//! figure's least change that counts -- its floor, or that noise where it
//! is the larger --
//!
//! - **better**: the whole interval below `1 / (1 + least)` (or below
//!   `-least`);
//! - **worse**: the whole interval above `1 + least` (above `least`);
//! - **equal within noise**: the whole interval inside the two;
//! - **undecided**: anything else, or runs too few for the confidence, or
//!   a candidate that **drifted** -- its two trends of one image apart
//!   beyond the floor, so that the machine, not the desktop, changed -- or
//!   whose two trends are too few to tell: counted as not better, never a
//!   claim. A drift excuses no worse figure: a candidate that drifted, or
//!   whose drift is not known, is still worse where its interval lies
//!   whole above `1 + floor`.
//!
//! Every figure is one where less is better. A record the harness found
//! invalid or unmet is not counted; how many were left out is said. A
//! figure one trend holds and the other does not, or that has no factor --
//! a value of nought on a ratio scale, or more than [`MOST_RUNS`] runs a
//! side -- is said as **not comparable**, never passed over. A trend
//! holds one image's records: one that mixes images, or a second trend of
//! another image than the candidate's (an empty candidate's included), is
//! refused ([`MIXED`]). The run ends 1 where any figure is worse -- a
//! finding with an owner -- and 0 otherwise.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_output::Output;

use super::record::{Row, Verdict};
use super::{Error, Options};
use crate::bench::statistics;

/// The confidence of every interval: 99 %, since some hundred figures are
/// compared at once and 95 % would call some five of them by chance.
pub const CONFIDENCE: f64 = 0.99;

/// The most runs a side a figure is compared on: the exact interval counts
/// the arrangements of both sides' runs in 128 bits, which hold them up to
/// some 65 a side.
pub const MOST_RUNS: usize = 60;

/// The scale a figure is compared on, with its least change that counts.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Scale {
    /// A factor, in the logarithm: the least relative change.
    Ratio(f64),
    /// A difference, on the figure's own scale: the least absolute change.
    Difference(f64),
}

/// The figures compared, as the harness keeps them (measurement 0337's
/// table, `data/figures`): a measure's name, its scale and its least
/// change, a line each.
pub const FIGURES: &str = include_str!("../../../atomos-hardware-harness/data/figures");

/// One figure of [`FIGURES`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Figure<'a> {
    /// The measure's name.
    pub name: &'a str,
    /// Its scale, with its least change.
    pub scale: Scale,
}

/// The figures of a figures `text`, its comment lines passed over; a line
/// that does not read as a name, a scale and a positive number is none.
#[must_use]
pub fn figures(text: &str) -> Vec<Figure<'_>> {
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let mut fields = line.split('\t');
            let (name, scale, least) = (fields.next()?, fields.next()?, fields.next()?);
            let least: f64 = least.parse().ok().filter(|least: &f64| *least > 0.0)?;
            let scale = match scale {
                "ratio" => Scale::Ratio(least),
                "difference" => Scale::Difference(least),
                _ => return None,
            };
            (fields.next().is_none() && !name.is_empty()).then_some(Figure { name, scale })
        })
        .collect()
}

/// What a comparison of one figure says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judgement {
    /// Less than the reference beyond the least change.
    Better,
    /// Within the least change of the reference, shown.
    Equal,
    /// More than the reference beyond the least change.
    Worse,
    /// Neither shown, or too few runs for the confidence.
    Undecided,
}

impl Judgement {
    /// How it is written.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Better => "better",
            Self::Equal => "equal within noise",
            Self::Worse => "worse",
            Self::Undecided => "undecided",
        }
    }
}

/// One figure of one claim, compared.
#[derive(Debug, Clone, PartialEq)]
pub struct Compared {
    /// The claim, by its kind of run ([`kind`]).
    pub claim: String,
    /// The figure.
    pub figure: String,
    /// The reference's runs and the candidate's.
    pub runs: (usize, usize),
    /// The estimate and its interval: a factor, or a difference.
    pub estimate: f64,
    /// The interval's low bound.
    pub low: f64,
    /// Its high bound.
    pub high: f64,
    /// The confidence it attains.
    pub confidence: f64,
    /// The least change it was judged against.
    pub least: f64,
    /// Whether the figure is a factor (true) or a difference.
    pub ratio: bool,
    /// What it says.
    pub judgement: Judgement,
    /// What the candidate's second trend says of it.
    pub drift: Drift,
}

/// What the candidate's second trend of its image says of a figure.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Drift {
    /// No second trend was given, or it does not hold the figure.
    Unasked,
    /// The two trends are this far apart, not beyond the floor: the
    /// day's own noise.
    Steady(f64),
    /// The two trends are this far apart beyond the floor: the machine
    /// changed between them.
    Drifted(f64),
    /// The two trends are too few runs for the confidence: whether the
    /// machine changed is not known.
    Unjudged,
}

/// A figure of a claim that could not be compared, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Apart {
    /// The claim, by its kind of run ([`kind`]).
    pub claim: String,
    /// The figure.
    pub figure: String,
    /// Why.
    pub why: &'static str,
}

impl Apart {
    /// The line a person reads.
    #[must_use]
    pub fn line(&self) -> String {
        format!(
            "{} {}: not comparable -- {}",
            self.claim, self.figure, self.why
        )
    }
}

/// Every figure of a comparison: those compared, and those apart.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Comparisons {
    /// The figures compared.
    pub compared: Vec<Compared>,
    /// The figures that could not be.
    pub apart: Vec<Apart>,
}

/// A figure's interval on its scale: the estimate, its bounds and the
/// confidence they attain.
struct Interval {
    estimate: f64,
    low: f64,
    high: f64,
    confidence: f64,
}

impl Scale {
    /// The interval of `after` against `before` on this scale; none where a
    /// ratio has a value of nought or below.
    fn interval(self, before: &[f64], after: &[f64]) -> Option<Interval> {
        match self {
            Self::Ratio(_) => {
                statistics::compared(before, after, CONFIDENCE).map(|shift| Interval {
                    estimate: shift.factor,
                    low: shift.low,
                    high: shift.high,
                    confidence: shift.confidence,
                })
            }
            Self::Difference(_) => {
                statistics::differed(before, after, CONFIDENCE).map(|difference| Interval {
                    estimate: difference.estimate,
                    low: difference.low,
                    high: difference.high,
                    confidence: difference.confidence,
                })
            }
        }
    }

    /// The floor of the least change.
    const fn floor(self) -> f64 {
        match self {
            Self::Ratio(least) | Self::Difference(least) => least,
        }
    }

    /// The bounds of no change within `least`, below and above.
    fn bounds(self, least: f64) -> (f64, f64) {
        match self {
            Self::Ratio(_) => (1.0 / (1.0 + least), 1.0 + least),
            Self::Difference(_) => (-least, least),
        }
    }

    /// How far `estimate` is from no change, as a least change.
    fn departure(self, estimate: f64) -> f64 {
        match self {
            Self::Ratio(_) => estimate.max(1.0 / estimate) - 1.0,
            Self::Difference(_) => estimate.abs(),
        }
    }
}

/// A judgement of the interval from `low` to `high`, which attained the
/// confidence `attained`, against the least change's bounds below and above
/// no change.
fn judged(low: f64, high: f64, (below, above): (f64, f64), attained: f64) -> Judgement {
    if attained < CONFIDENCE - 1e-9 {
        Judgement::Undecided
    } else if low > above {
        Judgement::Worse
    } else if high < below {
        Judgement::Better
    } else if low >= below && high <= above {
        Judgement::Equal
    } else {
        Judgement::Undecided
    }
}

/// The kind of run `row` is, which no figure is compared across: its
/// claim, or `suspend with the tone` where its wakes were held for the tone
/// (`tone-played` 1, [`super::tone::PLAYED`]) -- a held wake is a longer
/// wake with a sound stream running, so its resumes are not a plain run's.
#[must_use]
pub fn kind(row: &Row) -> String {
    let toned = row
        .record
        .measures
        .iter()
        .any(|measure| measure.name == super::tone::PLAYED && measure.value == 1);
    if toned {
        format!("{} with the tone", row.record.claim)
    } else {
        row.record.claim.clone()
    }
}

/// The values of `figure` in `rows`' records of the kind `kind`: the
/// records the harness measured, as numbers.
fn values(rows: &[Row], kind_of: &str, figure: &str) -> Vec<f64> {
    rows.iter()
        .filter(|row| kind(row) == kind_of && measured(row))
        .filter_map(|row| {
            row.record
                .measures
                .iter()
                .find(|measure| measure.name == figure)
        })
        .map(|measure| {
            #[expect(
                clippy::cast_precision_loss,
                reason = "a measure is an integer of a named unit, milliwatts to bytes, below 2^53 by far: f64 holds it exactly"
            )]
            let value = measure.value as f64;
            value
        })
        .collect()
}

/// Whether `row`'s record was measured: held, failed or recorded, never
/// invalid or unmet.
fn measured(row: &Row) -> bool {
    matches!(
        row.record.verdict,
        Verdict::Held | Verdict::Failed | Verdict::Recorded
    )
}

/// What `second`, a second trend of the candidate's image, says of its
/// `first` on `scale`.
fn drift(scale: Scale, first: &[f64], second: &[f64]) -> Drift {
    let Some(interval) = scale.interval(first, second) else {
        return Drift::Unasked;
    };
    match judged(
        interval.low,
        interval.high,
        scale.bounds(scale.floor()),
        interval.confidence,
    ) {
        Judgement::Better | Judgement::Worse => Drift::Drifted(interval.estimate),
        Judgement::Undecided if interval.confidence < CONFIDENCE - 1e-9 => Drift::Unjudged,
        Judgement::Equal | Judgement::Undecided => Drift::Steady(interval.estimate),
    }
}

/// Every figure either `reference` or `candidate` holds for a kind of run
/// ([`kind`]) both or either ran, compared where both hold it and said
/// apart otherwise; with
/// `again`, a second trend of the candidate's image, the two compared
/// together, and how far apart they are raising a figure's least change
/// where it is above the floor.
#[must_use]
pub fn compared(reference: &[Row], candidate: &[Row], again: Option<&[Row]>) -> Comparisons {
    let kinds: std::collections::BTreeSet<String> =
        reference.iter().chain(candidate).map(kind).collect();
    let mut found = Comparisons::default();
    for claim in &kinds {
        for Figure {
            name: figure,
            scale,
        } in figures(FIGURES)
        {
            let (before, first) = (
                values(reference, claim, figure),
                values(candidate, claim, figure),
            );
            let second = again.map_or_else(Vec::new, |again| values(again, claim, figure));
            let after: Vec<f64> = first.iter().chain(&second).copied().collect();
            let apart = |why| Apart {
                claim: claim.to_owned(),
                figure: figure.to_owned(),
                why,
            };
            let interval = match (before.is_empty(), first.is_empty()) {
                (true, true) => continue,
                (false, true) => Err("only the reference measured it"),
                (true, false) => Err("only the candidate measured it"),
                (false, false) if before.len().max(after.len()) > MOST_RUNS => {
                    Err("more runs a side than the exact interval is counted for")
                }
                (false, false) => scale
                    .interval(&before, &after)
                    .ok_or("a value of nought has no factor"),
            };
            let interval = match interval {
                Ok(interval) => interval,
                Err(why) => {
                    found.apart.push(apart(why));
                    continue;
                }
            };
            let drift = drift(scale, &first, &second);
            let least = match drift {
                Drift::Steady(estimate) => scale.departure(estimate).max(scale.floor()),
                Drift::Unasked | Drift::Drifted(_) | Drift::Unjudged => scale.floor(),
            };
            let judgement = match (
                drift,
                judged(
                    interval.low,
                    interval.high,
                    scale.bounds(least),
                    interval.confidence,
                ),
            ) {
                (Drift::Drifted(_) | Drift::Unjudged, Judgement::Worse) => Judgement::Worse,
                (Drift::Drifted(_) | Drift::Unjudged, _) => Judgement::Undecided,
                (Drift::Unasked | Drift::Steady(_), judgement) => judgement,
            };
            found.compared.push(Compared {
                claim: claim.to_owned(),
                figure: figure.to_owned(),
                runs: (before.len(), after.len()),
                estimate: interval.estimate,
                low: interval.low,
                high: interval.high,
                confidence: interval.confidence,
                least,
                ratio: matches!(scale, Scale::Ratio(_)),
                judgement,
                drift,
            });
        }
    }
    found
}

impl Compared {
    /// The line a person reads.
    #[must_use]
    pub fn line(&self) -> String {
        let estimate = if self.ratio {
            format!(
                "factor {:.3} [{:.3}, {:.3}], least {:.1} %",
                self.estimate,
                self.low,
                self.high,
                self.least * 100.0
            )
        } else {
            format!(
                "difference {:+.1} [{:+.1}, {:+.1}], least {:.1}",
                self.estimate, self.low, self.high, self.least
            )
        };
        let drift = match self.drift {
            Drift::Drifted(estimate) => {
                format!("; the candidate drifted between its two trends: {estimate:.3}")
            }
            Drift::Unjudged => {
                "; whether the candidate drifted is not known: its two trends are too few runs"
                    .to_owned()
            }
            Drift::Unasked | Drift::Steady(_) => String::new(),
        };
        format!(
            "{} {}: {} -- {estimate}, at {:.1} %, runs {} and {}{drift}",
            self.claim,
            self.figure,
            self.judgement.word(),
            self.confidence * 100.0,
            self.runs.0,
            self.runs.1
        )
    }
}

/// `compare`: two trends held against each other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comparison {
    /// The reference's trend: GNOME's frozen records.
    pub reference: PathBuf,
    /// The candidate's trend.
    pub candidate: PathBuf,
    /// A second trend of the candidate's image, for its noise.
    pub again: Option<PathBuf>,
}

/// `compare`'s words read.
///
/// # Errors
///
/// A usage error, named.
pub fn read(rest: &[String]) -> Result<Comparison, Error> {
    let mut options = Options {
        command: "compare",
        words: rest.iter(),
    };
    let (mut reference, mut candidate, mut again) = (None, None, None);
    while let Some(word) = options.words.next() {
        let slot = match word.as_str() {
            "--reference" => &mut reference,
            "--candidate" => &mut candidate,
            "--again" => &mut again,
            other => {
                return Err(Error::Word {
                    command: "compare",
                    word: other.to_owned(),
                });
            }
        };
        let value = options.value(word)?;
        if value.is_empty() {
            return Err(Error::NoValue(word.clone()));
        }
        options.once(word, slot, PathBuf::from(value))?;
    }
    Ok(Comparison {
        reference: reference.ok_or(Error::Missing {
            command: "compare",
            what: "--reference, the reference's trend",
        })?,
        candidate: candidate.ok_or(Error::Missing {
            command: "compare",
            what: "--candidate, the candidate's trend",
        })?,
        again,
    })
}

/// Why a trend could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// The file could not be read.
    #[error("{path} could not be read")]
    File {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A line is no trend row.
    #[error("{path}:{line} is no trend row")]
    Row {
        /// The file.
        path: PathBuf,
        /// The line's number, from one.
        line: usize,
        /// Why, and where, without what it held.
        #[source]
        source: crate::json::Unparsed,
    },
}

/// The rows of the trend file `path`; blank lines are none.
///
/// # Errors
///
/// [`Unread`] where it cannot be read or a line is no row.
pub fn rows(path: &Path) -> Result<Vec<Row>, Unread> {
    let text = std::fs::read_to_string(path).map_err(|source| Unread::File {
        path: path.to_owned(),
        source,
    })?;
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| {
            serde_json::from_str(line).map_err(|source| Unread::Row {
                path: path.to_owned(),
                line: index + 1,
                source: crate::json::Unparsed::of(&source),
            })
        })
        .collect()
}

/// The status of a comparison a trend of could not be read: `EX_IOERR`.
pub const UNREAD: u8 = 74;

/// The status of a comparison of a trend that mixes images, or of a second
/// trend of another image than the candidate's: `EX_DATAERR`.
pub const MIXED: u8 = 65;

/// The images `rows` were recorded on, one unknown where a row names none.
fn images(rows: &[Row]) -> std::collections::BTreeSet<&str> {
    rows.iter()
        .map(|row| row.image.as_deref().unwrap_or("unknown"))
        .collect()
}

/// `comparison` made: its table answered, a line a figure, and what it
/// rests on said to `output`. 1 where a figure is worse, [`MIXED`] where a
/// trend mixes images, [`UNREAD`] where one could not be read, 0 otherwise.
#[must_use]
pub fn made(comparison: &Comparison, output: &Output) -> u8 {
    let read = |path: &Path| rows(path);
    let (reference, candidate) = match (read(&comparison.reference), read(&comparison.candidate)) {
        (Ok(reference), Ok(candidate)) => (reference, candidate),
        (Err(error), _) | (_, Err(error)) => {
            output.error(&atomos_error::said(&error));
            return UNREAD;
        }
    };
    let again = match comparison.again.as_deref().map(read).transpose() {
        Ok(again) => again,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return UNREAD;
        }
    };
    let mut trends = vec![("reference", &reference), ("candidate", &candidate)];
    trends.extend(again.as_ref().map(|again| ("second trend", again)));
    for (name, rows) in &trends {
        let found = images(rows);
        if found.len() > 1 {
            output.error(&format!(
                "the {name} holds records of more than one image ({}): give each trend one image's records",
                found.into_iter().collect::<Vec<_>>().join(", ")
            ));
            return MIXED;
        }
        let left_out = rows.iter().filter(|row| !measured(row)).count();
        output.note(&format!(
            "the {name}: {} records of image {}, {left_out} invalid or unmet left out",
            rows.len(),
            found.into_iter().next().unwrap_or("none")
        ));
    }
    if let Some(again) = &again
        && !again.is_empty()
        && images(again) != images(&candidate)
    {
        output.error("the second trend is of another image than the candidate's: its noise is not the candidate's");
        return MIXED;
    }
    let found = compared(&reference, &candidate, again.as_deref());
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut table = String::new();
    for entry in &found.compared {
        *counts.entry(entry.judgement.word()).or_default() += 1;
        table.push_str(&entry.line());
        table.push('\n');
    }
    for entry in &found.apart {
        table.push_str(&entry.line());
        table.push('\n');
    }
    atomos_output::answer(&table);
    output.note(&format!(
        "{} figures compared: {}; {} not comparable",
        found.compared.len(),
        counts
            .iter()
            .map(|(word, count)| format!("{count} {word}"))
            .collect::<Vec<_>>()
            .join(", "),
        found.apart.len()
    ));
    u8::from(
        found
            .compared
            .iter()
            .any(|entry| entry.judgement == Judgement::Worse),
    )
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use proptest::prelude::*;

    use super::super::record::{Measure, Record, Row, Unit, Verdict};
    use super::{
        Apart, Comparison, Drift, FIGURES, Judgement, MOST_RUNS, Scale, compared, figures, judged,
        read, rows,
    };
    use crate::hardware::Error;

    fn row(claim: &str, verdict: Verdict, measures: &[(&str, i64)]) -> Row {
        Row {
            time: "2026-12-24T05:00:00Z".to_owned(),
            machine: "root@192.0.2.7".to_owned(),
            boot: "b".to_owned(),
            image: Some("5ad98194".to_owned()),
            harness: Some("atomos-hardware-harness 0.1.0".to_owned()),
            status: Some(0),
            renderer: super::super::record::UNKNOWN.to_owned(),
            record: Record {
                claim: claim.to_owned(),
                requirements: vec!["M22.353".to_owned()],
                verdict,
                measures: measures
                    .iter()
                    .map(|&(name, value)| Measure {
                        name: name.to_owned(),
                        value,
                        unit: Unit::Count,
                    })
                    .collect(),
                evidence: Vec::new(),
            },
        }
    }

    fn series(claim: &str, figure: &str, values: &[i64]) -> Vec<Row> {
        values
            .iter()
            .map(|&value| row(claim, Verdict::Recorded, &[(figure, value)]))
            .collect()
    }

    #[test]
    fn a_figure_is_better_worse_equal_or_undecided_by_its_interval_alone() {
        // Technique: equivalence classes and the boundary of the attained
        // confidence. Oracle: measurement 0337's rule.
        let gnome = series(
            "idle-lit",
            "package-power",
            &[2_000, 2_010, 1_990, 2_005, 1_995],
        );
        let lower = series(
            "idle-lit",
            "package-power",
            &[1_600, 1_610, 1_590, 1_605, 1_595],
        );
        let higher = series(
            "idle-lit",
            "package-power",
            &[2_400, 2_410, 2_390, 2_405, 2_395],
        );
        let same = series(
            "idle-lit",
            "package-power",
            &[2_001, 2_009, 1_991, 2_004, 1_996],
        );
        let wide = series(
            "idle-lit",
            "package-power",
            &[1_900, 2_100, 1_950, 2_080, 2_000],
        );
        for (candidate, expected) in [
            (&lower, Judgement::Better),
            (&higher, Judgement::Worse),
            (&same, Judgement::Equal),
            (&wide, Judgement::Undecided),
        ] {
            let found = compared(&gnome, candidate, None);
            assert_eq!(found.apart, Vec::<Apart>::new());
            let found = found.compared;
            assert_eq!(found.len(), 1, "{found:?}");
            assert_eq!(found[0].judgement, expected, "{}", found[0].line());
            assert_eq!(found[0].runs, (5, 5));
        }
        // Four runs a side attain 97.1 %, under 99 %: undecided, however
        // clear.
        let few = compared(&gnome[..4], &lower[..4], None).compared;
        assert_eq!(few[0].judgement, Judgement::Undecided);
        assert!(
            few[0]
                .line()
                .starts_with("idle-lit package-power: undecided -- factor 0.8"),
            "{}",
            few[0].line()
        );
    }

    #[test]
    fn frames_dropped_are_compared_as_counts_on_their_own_scale() {
        let gnome = series("overview", "dropped", &[3, 4, 2, 5, 3]);
        let none = series("overview", "dropped", &[0, 0, 0, 0, 0]);
        let found = compared(&gnome, &none, None).compared;
        assert_eq!(found[0].judgement, Judgement::Better);
        assert!(!found[0].ratio);
        assert!(
            found[0].line().contains("difference -3.0"),
            "{}",
            found[0].line()
        );
        let both_none = compared(&none, &none, None).compared;
        assert_eq!(both_none[0].judgement, Judgement::Equal);
        // Counts read on their own scale for the day's noise too: a second
        // trend two frames above the first, by its estimate, but not shown
        // beyond the floor, raises the least change to two; one that drops
        // two frames more every run drifted.
        let spread = series("overview", "dropped", &[4, 0, 3, 2, 0]);
        let found = compared(&gnome, &none, Some(&spread)).compared;
        assert_eq!(found[0].drift, Drift::Steady(2.0));
        assert!((found[0].least - 2.0).abs() < 1e-12, "{}", found[0].line());
        assert_eq!(found[0].runs, (5, 10));
        let drifted = series("overview", "dropped", &[2, 2, 2, 2, 2]);
        let found = compared(&gnome, &none, Some(&drifted)).compared;
        assert_eq!(found[0].judgement, Judgement::Undecided);
        assert_eq!(found[0].drift, Drift::Drifted(2.0));
    }

    #[test]
    fn invalid_and_unmet_records_and_unshared_claims_are_left_out() {
        let mut gnome = series("idle-lit", "package-power", &[2_000; 5]);
        gnome.push(row("idle-lit", Verdict::Invalid, &[("package-power", 1)]));
        gnome.push(row("gpu", Verdict::Held, &[("package-power", 1)]));
        let mut atomos = series("idle-lit", "package-power", &[1_000; 5]);
        atomos.push(row(
            "idle-lit",
            Verdict::Unmet,
            &[("package-power", 99_999)],
        ));
        let found = compared(&gnome, &atomos, None);
        assert_eq!(found.compared.len(), 1);
        assert_eq!(found.compared[0].runs, (5, 5));
        // A claim one desktop alone ran is said, never passed over.
        let gpu = Apart {
            claim: "gpu".to_owned(),
            figure: "package-power".to_owned(),
            why: "only the reference measured it",
        };
        assert_eq!(found.apart, std::slice::from_ref(&gpu));
        assert_eq!(
            gpu.line(),
            "gpu package-power: not comparable -- only the reference measured it"
        );
        assert_eq!(
            compared(&atomos, &gnome, None).apart[0].why,
            "only the candidate measured it"
        );
        // A figure of nought on a ratio scale has no factor: said apart.
        let zero = series("idle-lit", "package-power", &[0; 5]);
        let found = compared(&gnome, &zero, None);
        assert_eq!(found.compared, Vec::<super::Compared>::new());
        // The claims in order: gpu, then idle-lit.
        assert_eq!(found.apart.len(), 2);
        assert_eq!(found.apart[1].why, "a value of nought has no factor");
    }

    /// A `suspend` whose wakes were held for the tone is another kind of
    /// run than one whose were not: its resumes are held against runs of
    /// its own kind alone, never pooled with a plain run's.
    #[test]
    fn suspend_with_the_tone_is_compared_with_its_own_kind_alone() {
        let plain = |values: &[i64]| -> Vec<Row> {
            values
                .iter()
                .map(|&value| {
                    row(
                        "suspend",
                        Verdict::Held,
                        &[("resume-max", value), ("tone-played", 0)],
                    )
                })
                .collect()
        };
        let toned = |values: &[i64]| -> Vec<Row> {
            values
                .iter()
                .map(|&value| {
                    row(
                        "suspend",
                        Verdict::Held,
                        &[("resume-max", value), ("tone-played", 1)],
                    )
                })
                .collect()
        };
        assert_eq!(super::kind(&plain(&[1])[0]), "suspend");
        assert_eq!(super::kind(&toned(&[1])[0]), "suspend with the tone");
        // A record from before the measure was kept is a plain run.
        assert_eq!(
            super::kind(&row("suspend", Verdict::Held, &[("resume-max", 1)])),
            "suspend"
        );
        let reference = plain(&[400, 402, 398, 401, 399]);
        let mut candidate = plain(&[401, 399, 400, 402, 398]);
        candidate.extend(toned(&[800, 802, 798, 801, 799]));
        let found = compared(&reference, &candidate, None);
        assert_eq!(found.compared.len(), 1, "{:?}", found.compared);
        assert_eq!(found.compared[0].claim, "suspend");
        assert_eq!(found.compared[0].runs, (5, 5));
        assert_eq!(found.compared[0].judgement, Judgement::Equal);
        assert!(
            found.apart.contains(&Apart {
                claim: "suspend with the tone".to_owned(),
                figure: "resume-max".to_owned(),
                why: "only the candidate measured it",
            }),
            "{:?}",
            found.apart
        );
    }

    #[test]
    fn the_day_s_two_candidate_trends_are_pooled_and_their_distance_is_its_noise() {
        // Technique: equivalence classes. Oracle: measurement 0337's rule --
        // A B A: both of the candidate's trends are compared with the
        // reference; how far apart they are by their estimate is the least
        // change where it is above the floor; apart beyond the floor they
        // drifted, and too few runs to tell decide nothing either.
        let power = |values: &[i64]| series("idle-lit", "package-power", values);
        let gnome = power(&[2_000, 2_002, 1_998, 2_001, 1_999]);
        let atomos = power(&[1_900, 1_902, 1_898, 1_901, 1_899]);
        let alone = compared(&gnome, &atomos, None).compared;
        assert_eq!(alone[0].judgement, Judgement::Better);
        assert_eq!(alone[0].drift, Drift::Unasked);
        // The second trend the same: pooled, ten runs, still better.
        let found = compared(&gnome, &atomos, Some(&atomos)).compared;
        assert_eq!(found[0].runs, (5, 10));
        assert_eq!(found[0].judgement, Judgement::Better);
        assert!((found[0].least - 0.03).abs() < 1e-12);
        // A second trend 4.2 % above by its estimate, its interval wide:
        // the least change is 4.2 %.
        let spread = power(&[1_980, 2_200, 1_700, 2_010, 1_800]);
        let found = compared(&gnome, &atomos, Some(&spread)).compared;
        let Drift::Steady(apart) = found[0].drift else {
            panic!("{}", found[0].line());
        };
        assert!((apart - 1_980.0 / 1_900.0).abs() < 1e-9, "{apart}");
        assert!((found[0].least - (apart - 1.0)).abs() < 1e-12);
        // Tightly 5 % above: drifted, nothing decided.
        let drifted = power(&[1_995, 1_997, 1_993, 1_996, 1_994]);
        let found = compared(&gnome, &atomos, Some(&drifted)).compared;
        assert_eq!(found[0].judgement, Judgement::Undecided);
        assert!(
            found[0]
                .line()
                .ends_with("; the candidate drifted between its two trends: 1.050"),
            "{}",
            found[0].line()
        );
        // Four runs against five attain 98.4 %: whether it drifted is not
        // known, and nothing is decided.
        let few = power(&[1_900, 1_902, 1_898, 1_901]);
        let found = compared(&gnome, &atomos, Some(&few)).compared;
        assert_eq!(found[0].drift, Drift::Unjudged);
        assert_eq!(found[0].judgement, Judgement::Undecided);
        assert!(
            found[0].line().contains("is not known"),
            "{}",
            found[0].line()
        );
        // A drift excuses no worse figure: a candidate a fifth above the
        // reference stays worse whether its drift is not known or shown.
        let heavy = power(&[2_400, 2_410, 2_390, 2_405, 2_395]);
        let short = power(&[2_400, 2_402, 2_398, 2_401]);
        let found = compared(&gnome, &heavy, Some(&short)).compared;
        assert_eq!(found[0].drift, Drift::Unjudged);
        assert_eq!(found[0].judgement, Judgement::Worse, "{}", found[0].line());
        let higher = power(&[2_520, 2_522, 2_518, 2_521, 2_519]);
        let found = compared(&gnome, &heavy, Some(&higher)).compared;
        assert!(
            matches!(found[0].drift, Drift::Drifted(_)),
            "{}",
            found[0].line()
        );
        assert_eq!(found[0].judgement, Judgement::Worse, "{}", found[0].line());
        // A second trend without the figure leaves the floor.
        let other = series("idle-lit", "battery-drain", &[1; 5]);
        let found = compared(&gnome, &atomos, Some(&other)).compared;
        assert_eq!(found[0].drift, Drift::Unasked);
        assert_eq!(found[0].runs, (5, 5));
        assert!((found[0].least - 0.03).abs() < 1e-12);
    }

    #[test]
    fn more_runs_than_the_exact_interval_counts_are_said_apart() {
        let many = series("idle-lit", "package-power", &[2_000; MOST_RUNS + 1]);
        let few = series("idle-lit", "package-power", &[1_000; 5]);
        let found = compared(&many, &few, None);
        assert_eq!(found.compared, Vec::<super::Compared>::new());
        assert_eq!(
            found.apart[0].why,
            "more runs a side than the exact interval is counted for"
        );
    }

    #[test]
    fn every_judgement_has_its_word() {
        assert_eq!(
            [
                Judgement::Better,
                Judgement::Equal,
                Judgement::Worse,
                Judgement::Undecided
            ]
            .map(Judgement::word),
            ["better", "equal within noise", "worse", "undecided"]
        );
    }

    #[test]
    fn the_harness_s_figures_read_whole_and_a_wrong_line_is_none() {
        // Oracle: measurement 0337's table, which the harness's file holds.
        let read = figures(FIGURES);
        let lines = FIGURES
            .lines()
            .filter(|line| !line.starts_with('#'))
            .count();
        assert_eq!(read.len(), lines, "every line of the file reads");
        assert_eq!(
            read.iter()
                .find(|figure| figure.name == "package-power")
                .map(|figure| figure.scale),
            Some(Scale::Ratio(0.03))
        );
        assert_eq!(
            read.iter()
                .find(|figure| figure.name == "dropped")
                .map(|figure| figure.scale),
            Some(Scale::Difference(1.0))
        );
        for wrong in [
            "a\tratio",
            "a\tlogarithm\t0.03",
            "a\tratio\t0",
            "a\tratio\t-1",
            "a\tratio\tsome",
            "\tratio\t0.03",
            "a\tratio\t0.03\tmore",
        ] {
            assert_eq!(figures(wrong), Vec::<super::Figure<'_>>::new(), "{wrong:?}");
        }
    }

    #[test]
    fn the_command_line_names_both_trends_once_each() {
        let words = |line: &str| {
            line.split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            read(&words(
                "--reference g.jsonl --candidate a.jsonl --again b.jsonl"
            )),
            Ok(Comparison {
                reference: PathBuf::from("g.jsonl"),
                candidate: PathBuf::from("a.jsonl"),
                again: Some(PathBuf::from("b.jsonl")),
            })
        );
        assert!(matches!(
            read(&words("--candidate a")),
            Err(Error::Missing { .. })
        ));
        assert!(matches!(
            read(&words("--reference g")),
            Err(Error::Missing { .. })
        ));
        assert!(matches!(
            read(&words("--reference g --reference h --candidate a")),
            Err(Error::Word { .. })
        ));
        assert!(matches!(
            read(&words("--reference")),
            Err(Error::NoValue(_))
        ));
        assert_eq!(
            read(&["--reference".to_owned(), String::new()]),
            Err(Error::NoValue("--reference".to_owned()))
        );
        assert!(matches!(read(&words("idle-lit")), Err(Error::Word { .. })));
    }

    #[test]
    fn a_trend_is_read_row_by_row_and_a_bad_line_is_named_by_its_number() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("trend.jsonl");
        let good = row("idle-lit", Verdict::Recorded, &[("package-power", 700)]).line();
        std::fs::write(&path, format!("{good}\n{good}")).expect("written");
        assert_eq!(rows(&path).expect("read").len(), 2);
        std::fs::write(&path, format!("{good}{{\"time\": 1}}\n")).expect("written");
        assert_eq!(
            rows(&path).expect_err("no row").to_string(),
            format!("{}:2 is no trend row", path.display())
        );
        assert!(rows(&directory.path().join("none")).is_err());
    }

    #[test]
    fn a_comparison_ends_one_where_a_figure_is_worse() {
        let directory = tempfile::tempdir().expect("a directory");
        let write = |name: &str, values: &[i64]| {
            let path = directory.path().join(name);
            let text: String = series("idle-lit", "package-power", values)
                .iter()
                .map(Row::line)
                .collect();
            std::fs::write(&path, text).expect("written");
            path
        };
        let output = atomos_output::Output::new(false);
        let gnome = write("gnome.jsonl", &[2_000, 2_010, 1_990, 2_005, 1_995]);
        let worse = write("worse.jsonl", &[2_400, 2_410, 2_390, 2_405, 2_395]);
        let better = write("better.jsonl", &[1_600, 1_610, 1_590, 1_605, 1_595]);
        let compare = |candidate: &PathBuf, again: Option<PathBuf>| {
            super::made(
                &Comparison {
                    reference: gnome.clone(),
                    candidate: candidate.clone(),
                    again,
                },
                &output,
            )
        };
        assert_eq!(compare(&worse, None), 1);
        assert_eq!(compare(&better, Some(better.clone())), 0);
        // Equal, and a figure apart, end 0.
        let equal = write("equal.jsonl", &[2_001, 2_009, 1_991, 2_004, 1_996]);
        let mut apart = std::fs::read_to_string(&equal).expect("read");
        apart.push_str(&row("gpu", Verdict::Held, &[("package-power", 1)]).line());
        std::fs::write(&equal, apart).expect("written");
        assert_eq!(compare(&equal, None), 0);
        // An empty trend compares nothing.
        let empty = directory.path().join("empty.jsonl");
        std::fs::write(&empty, "").expect("written");
        assert_eq!(compare(&empty, None), 0);
        // A trend of two images is refused, and so is a second trend of
        // another image than the candidate's.
        let mut other = row("idle-lit", Verdict::Recorded, &[("package-power", 1)]);
        other.image = Some("c0ffee00".to_owned());
        let mixed = directory.path().join("mixed.jsonl");
        std::fs::write(
            &mixed,
            format!(
                "{}{}",
                std::fs::read_to_string(&better).expect("read"),
                other.line()
            ),
        )
        .expect("written");
        assert_eq!(compare(&mixed, None), super::MIXED);
        let elsewhere = directory.path().join("elsewhere.jsonl");
        std::fs::write(&elsewhere, other.line()).expect("written");
        assert_eq!(compare(&better, Some(elsewhere)), super::MIXED);
        // A second trend beside an empty candidate is not its second.
        assert_eq!(compare(&empty, Some(better.clone())), super::MIXED);
        assert_eq!(compare(&directory.path().join("none"), None), super::UNREAD);
        assert_eq!(
            compare(&better, Some(directory.path().join("none"))),
            super::UNREAD
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: metamorphic. Oracle: the rule's symmetry -- swapping
        /// the desktops swaps better and worse and keeps the others; scaling
        /// both by one factor changes no judgement.
        #[test]
        fn swapping_inverts_and_scaling_keeps_the_judgement(
            reference in prop::collection::vec(500_i64..5_000, 5..9),
            candidate in prop::collection::vec(500_i64..5_000, 5..9),
            scale in 2_i64..5,
        ) {
            let a = series("idle-lit", "package-power", &reference);
            let b = series("idle-lit", "package-power", &candidate);
            let forward = compared(&a, &b, None).compared[0].judgement;
            let backward = compared(&b, &a, None).compared[0].judgement;
            let swapped = match forward {
                Judgement::Better => Judgement::Worse,
                Judgement::Worse => Judgement::Better,
                other => other,
            };
            prop_assert_eq!(backward, swapped);
            let scaled = |values: &[i64]| values.iter().map(|value| value * scale).collect::<Vec<_>>();
            let again = compared(
                &series("idle-lit", "package-power", &scaled(&reference)),
                &series("idle-lit", "package-power", &scaled(&candidate)),
                None,
            ).compared[0].judgement;
            prop_assert_eq!(again, forward);
        }

        /// Technique: metamorphic. Oracle: containment -- an interval
        /// inside another shows at least as much: where the outer one is
        /// better, worse or equal, the inner one is judged the same.
        #[test]
        fn an_interval_inside_another_is_judged_as_the_outer_one_where_it_is_decided(
            low in atomos_testkit::floats::within(-3.0_f64..3.0),
            width in atomos_testkit::floats::within(0.0_f64..3.0),
            from in atomos_testkit::floats::within(0.0_f64..1.0),
            to in atomos_testkit::floats::within(0.0_f64..1.0),
        ) {
            let bounds = (-1.0, 1.0);
            let outer = judged(low, low + width, bounds, 0.995);
            let (from, to) = (from.min(to), from.max(to));
            let inner = judged(low + width * from, low + width * to, bounds, 0.995);
            if outer != Judgement::Undecided {
                prop_assert_eq!(inner, outer);
            }
            // Below the confidence, nothing is decided.
            prop_assert_eq!(judged(low, low + width, bounds, 0.97), Judgement::Undecided);
        }
    }
}
