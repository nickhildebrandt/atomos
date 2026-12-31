// SPDX-License-Identifier: Apache-2.0

//! A claim's runs on one machine and image combined (decision 0343): the
//! product of the e-values each run stopped at, read from the trend, so
//! that a claim run again after a red continues one test rather than
//! looking at a fresh one until a point falls within.
//!
//! A run of a claim judged sequentially -- the latency claims -- keeps the
//! natural logarithms of its two stopped e-values among its measures, in
//! thousandths rounded down. The runs of the same claim on the same machine
//! and image, the one just made the last, are multiplied in the order they
//! ran ([`atomos_statistics::Runs`]); the decision the product first
//! reaches stands, each wrong with a probability of at most half of one
//! less the confidence over every run there will ever be. Where no
//! decision is reached the claim is undecided, and says so.

use atomos_statistics::{Evidence, Level, Runs};

use super::record::{Record, Row, Verdict};

/// The measure of a run's stopped e-value against its quantile being
/// within the budget, as the harness names it
/// (`atomos_hardware_harness::claims::latency::EVIDENCE_AGAINST_WITHIN`).
pub const EVIDENCE_AGAINST_WITHIN: &str = "evidence-against-within";

/// The measure of its stopped e-value against its being above, likewise.
pub const EVIDENCE_AGAINST_ABOVE: &str = "evidence-against-above";

/// The confidence the claims' runs are combined at, the one each run is
/// judged at: 95 % (decision 0225).
pub const CONFIDENCE: Level = Level::percent::<95>();

/// The evidence `record` kept, where it keeps both its stopped e-values
/// and its samples were judged: held, failed or undecided. An invalid run
/// -- its recording untrusted, or a latency claim under load whose load
/// was not there -- and an unmet one -- its scene busy -- keep the figures
/// they measured, which judge nothing and are combined with nothing.
#[must_use]
pub fn evidence(record: &Record) -> Option<Evidence> {
    if !matches!(
        record.verdict,
        Verdict::Held | Verdict::Failed | Verdict::Undecided
    ) {
        return None;
    }
    let measure = |name: &str| {
        record
            .measures
            .iter()
            .find(|measure| measure.name == name)
            .map(|measure| measure.value)
    };
    Some(Evidence::of_thousandths(
        measure(EVIDENCE_AGAINST_WITHIN)?,
        measure(EVIDENCE_AGAINST_ABOVE)?,
    ))
}

/// The runs of `row`'s claim on its machine and image combined: those of
/// `earlier` -- the trend before it, in its order -- that keep their
/// evidence, then `row`; none where `row` keeps none.
#[must_use]
pub fn combined(earlier: &[Row], row: &Row) -> Option<Runs> {
    let last = evidence(&row.record)?;
    let mut runs = Runs::new(CONFIDENCE);
    for before in earlier.iter().filter(|before| {
        before.machine == row.machine
            && before.image == row.image
            && before.record.claim == row.record.claim
    }) {
        if let Some(evidence) = evidence(&before.record) {
            runs.take(evidence);
        }
    }
    runs.take(last);
    Some(runs)
}

/// The rows of a trend's `text`, a JSON line each.
///
/// # Errors
///
/// The number of the first line, from one, that is no row: a trend that
/// does not read is said, never read in part.
pub fn rows(text: &str) -> Result<Vec<Row>, usize> {
    text.lines()
        .enumerate()
        .map(|(index, line)| atomos_json::from_str(line).map_err(|_| index + 1))
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_statistics::Standing;

    use super::{EVIDENCE_AGAINST_ABOVE, EVIDENCE_AGAINST_WITHIN, combined, evidence, rows};
    use crate::hardware::record::{Measure, Record, Row, Unit, Verdict};

    /// A row of `claim` on `image`, of `verdict`, keeping the evidence
    /// `kept` where it keeps any.
    fn row(claim: &str, image: &str, verdict: Verdict, kept: Option<(i64, i64)>) -> Row {
        let measures = kept.map_or_else(Vec::new, |(within, above)| {
            vec![
                Measure {
                    name: EVIDENCE_AGAINST_WITHIN.to_owned(),
                    value: within,
                    unit: Unit::PerMille,
                },
                Measure {
                    name: EVIDENCE_AGAINST_ABOVE.to_owned(),
                    value: above,
                    unit: Unit::PerMille,
                },
            ]
        });
        Row {
            time: "2026-12-24T17:00:00Z".to_owned(),
            machine: "root@laptop".to_owned(),
            boot: "boot".to_owned(),
            image: Some(image.to_owned()),
            harness: Some("atomos-hardware-harness 0.1.0".to_owned()),
            status: Some(75),
            renderer: "Mesa Intel(R) Graphics (ADL GT2) on /dev/dri/card0, on the GPU".to_owned(),
            record: Record {
                claim: claim.to_owned(),
                requirements: Vec::new(),
                verdict,
                measures,
                evidence: Vec::new(),
            },
        }
    }

    /// Verifies: REQ-CI-661. Technique: scenario, partition (another
    /// image, another claim, a row keeping no evidence, a line that is no
    /// row). Oracle: the threshold worked by hand -- 95 %'s ln 40, some
    /// 3.689: two undecided runs of 2.0 against above decide within at the
    /// second, and only rows of the claim on the image count.
    #[test]
    fn a_claim_s_runs_on_its_image_combine_into_one_decision() {
        let undecided = |image| {
            row(
                "pointer-latency",
                image,
                Verdict::Undecided,
                Some((-500, 2_000)),
            )
        };
        let first = undecided("aaaa");
        let alone = combined(&[], &first).expect("evidence");
        assert_eq!((alone.count(), alone.decided()), (1, None));
        let earlier = [
            undecided("bbbb"),
            row(
                "touchpad-latency",
                "aaaa",
                Verdict::Undecided,
                Some((-500, 2_000)),
            ),
            row("pointer-latency", "aaaa", Verdict::Recorded, None),
            first.clone(),
        ];
        let runs = combined(&earlier, &undecided("aaaa")).expect("evidence");
        assert_eq!(runs.count(), 2);
        assert_eq!(runs.decided(), Some(Standing::Within));
        assert_eq!(combined(&earlier, &earlier[2]), None);
        assert_eq!(evidence(&earlier[2].record), None);
        // A run that judged nothing keeps its e-values all the same --
        // an invalid one, a latency claim under a load that was not there,
        // or an unmet one, its scene busy --, and they are combined with
        // nothing: neither alone nor with the runs before it.
        for unjudged in [Verdict::Invalid, Verdict::Unmet, Verdict::Recorded] {
            let kept = row("pointer-latency", "aaaa", unjudged, Some((-500, 5_000)));
            assert_eq!(evidence(&kept.record), None, "{unjudged:?}");
            assert_eq!(combined(&earlier, &kept), None, "{unjudged:?}");
            let runs = combined(&[kept], &undecided("aaaa")).expect("evidence");
            assert_eq!(runs.count(), 1, "{unjudged:?}");
        }
        for judged in [Verdict::Held, Verdict::Failed] {
            let kept = row("pointer-latency", "aaaa", judged, Some((-500, 2_000)));
            assert!(evidence(&kept.record).is_some(), "{judged:?}");
        }
        let text = format!("{}{}", earlier[0].line(), first.line());
        assert_eq!(rows(&text), Ok(vec![earlier[0].clone(), first.clone()]));
        assert_eq!(rows(""), Ok(Vec::new()));
        let broken = format!("{}not a row\n{}", earlier[0].line(), first.line());
        assert_eq!(rows(&broken), Err(2));
    }
}
