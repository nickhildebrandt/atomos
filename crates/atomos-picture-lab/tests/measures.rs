// SPDX-License-Identifier: Apache-2.0

//! The measures, each held to a case computed by hand and to its
//! properties over any input: a run's median and 90th percentile, a count
//! as a figure, megapixels a second, an encoder's size at a quality, a
//! ratio, a geometric mean, and a colour transform's deviation in code
//! values.

mod common;

use atomos_picture_lab::deviation::{Deviation, Unequal, Why, read};
use atomos_picture_lab::engines::Refused;
use atomos_picture_lab::measures::{
    Summary, figure, geometric_mean, megapixels_per_second, ratio, size_at_quality,
};
use atomos_picture_lab::readings::{Intent, Readings};
use proptest::prelude::{any, prop, prop_assert, prop_assert_eq, proptest};

use common::{RELEASES, engines, manifest};

/// Verifies: REQ-FORMAT-267. Technique: boundary. Oracle: specification.
/// Cases computed by hand: the median the middle run or the mean
/// of the middle two; the 90th percentile by Hyndman and Fan's eighth
/// definition, h = (n + 1/3) p + 1/3 -- for fifteen runs of 1000 to 15000
/// h = 14.1333, so 14000 + 0.1333 x 1000; for sixteen of 1 to 16
/// h = 15.0333, so 15.0333; one run is every figure; none is none.
#[test]
fn a_run_s_summary_is_its_median_and_90th_percentile() {
    let fifteen: Vec<u64> = (1..=15).rev().map(|run| run * 1000).collect();
    let summary = Summary::of(&fifteen).expect("fifteen runs");
    assert_eq!(summary.runs, 15);
    assert!((summary.median - 8000.0).abs() < 1e-9, "{summary:?}");
    assert!(
        (summary.p90 - (14000.0 + 1000.0 * 2.0 / 15.0)).abs() < 1e-6,
        "{summary:?}"
    );
    let sixteen: Vec<u64> = (1..=16).collect();
    let summary = Summary::of(&sixteen).expect("sixteen runs");
    assert!((summary.median - 8.5).abs() < 1e-12, "{summary:?}");
    assert!(
        (summary.p90 - (15.0 + 1.0 / 30.0)).abs() < 1e-9,
        "{summary:?}"
    );
    let one = Summary::of(&[42]).expect("one run");
    assert_eq!((one.median, one.p90, one.runs), (42.0, 42.0, 1));
    assert_eq!(Summary::of(&[]), None);
}

/// Verifies: REQ-FORMAT-267. Technique: boundary. Oracle: specification.
/// Cases computed by hand: 12 megapixels in 0.1 s are 120 a second, in
/// no time or in a time not finite none; a ratio of 50 to 100 is 0.5 and of nought, an infinite or
/// not-a-number none; the geometric mean of 0.5 and 2 is 1, of 2 and 8 is
/// 4, of nothing or of a ratio of nought none; a count is its exact figure
/// up to 2^53 and the nearest beyond.
#[test]
fn the_figures_are_as_computed_by_hand() {
    assert!(
        (megapixels_per_second(4000, 3000, 100_000_000.0).expect("a speed") - 120.0).abs() < 1e-9
    );
    assert_eq!(megapixels_per_second(4000, 3000, 0.0), None);
    assert_eq!(megapixels_per_second(4000, 3000, f64::INFINITY), None);
    assert_eq!(ratio(50.0, 100.0), Some(0.5));
    for (measured, reference) in [
        (0.0, 1.0),
        (1.0, 0.0),
        (-1.0, 1.0),
        (f64::INFINITY, 1.0),
        (1.0, f64::NAN),
    ] {
        assert_eq!(ratio(measured, reference), None, "{measured} {reference}");
    }
    assert!((geometric_mean(&[0.5, 2.0]).expect("a mean") - 1.0).abs() < 1e-12);
    assert!((geometric_mean(&[2.0, 8.0]).expect("a mean") - 4.0).abs() < 1e-12);
    assert_eq!(geometric_mean(&[]), None);
    assert_eq!(geometric_mean(&[1.0, 0.0]), None);
    assert_eq!(geometric_mean(&[1.0, f64::NAN]), None);
    assert_eq!(figure(0), 0.0);
    assert_eq!(figure(5), 5.0);
    assert_eq!(figure(1 << 40), 1_099_511_627_776.0);
    assert_eq!(figure((1 << 53) - 1), 9_007_199_254_740_991.0);
    assert_eq!(figure(u64::MAX), 18_446_744_073_709_551_616.0);
}

/// Verifies: REQ-FORMAT-267. Technique: boundary. Oracle: specification.
/// A case computed by hand: samples 10, 20, 30, 40 against 10,
/// 21, 33, 40 differ by 0, 1, 3 and 0 -- a largest of 3, a mean of 1, two
/// differing (a half), one by more than one (a quarter); unequal lengths
/// refused; none, none.
#[test]
fn a_deviation_is_as_computed_by_hand() {
    let deviation = Deviation::of(&[10_u8, 20, 30, 40], &[10, 21, 33, 40]).expect("equal");
    assert_eq!(
        deviation,
        Deviation {
            samples: 4,
            max: 3,
            mean: 1.0,
            differing: 2,
            over_one: 1,
        }
    );
    assert!((deviation.differing_share() - 0.5).abs() < f64::EPSILON);
    assert!((deviation.over_one_share() - 0.25).abs() < f64::EPSILON);
    let wide = Deviation::of(&[0_u16, 65535], &[65535, 0]).expect("equal");
    assert_eq!((wide.max, wide.mean), (65535, 65535.0));
    assert_eq!(
        Deviation::of(&[1_u8], &[1, 2]),
        Err(Unequal {
            computed: 1,
            reference: 2
        })
    );
    let none = Deviation::of::<u8>(&[], &[]).expect("equal");
    assert_eq!(
        (none.samples, none.mean, none.differing_share()),
        (0, 0.0, 0.0)
    );
}

/// The deviations' rows of the tests: zune-jpeg against libjpeg-turbo,
/// standing in for a colour engine and lcms2.
fn deviation_row(depth: &str, intent: &str, figures: &str) -> String {
    format!(
        "zune-jpeg\t0.5.17\tlibjpeg-turbo\t3.2.0\t{depth}\t{intent}\tp3\tphotos/big.jpg\t{figures}\n"
    )
}

/// Wrong rows of the deviations, and why each is refused.
fn wrong_deviations() -> Vec<(String, Why)> {
    vec![
        (
            "zune-jpeg\t0.5.17\n".to_owned(),
            Why::Form(atomos_tsv::Misfit::Missing("reference")),
        ),
        (
            deviation_row("12", "relative", "1\t0\t0\t0\t0"),
            Why::Depth("12".to_owned()),
        ),
        (
            deviation_row("8", "vivid", "1\t0\t0\t0\t0"),
            Why::Intent("vivid".to_owned()),
        ),
        (
            deviation_row("8", "relative", "1\t0\t0\t0\t0").replace("\tp3\t", "\tP3\t"),
            Why::Source("P3".to_owned()),
        ),
        (
            deviation_row("8", "relative", "x\t0\t0\t0\t0"),
            Why::Figure("samples"),
        ),
        (
            deviation_row("8", "relative", "4\t1\t2\t1\t0"),
            Why::Figure("mean"),
        ),
        (
            deviation_row("8", "relative", "4\t1\tNaN\t1\t0"),
            Why::Figure("mean"),
        ),
        (
            deviation_row("8", "relative", "4\t1\t1\t5\t0"),
            Why::Figure("differing"),
        ),
        (
            deviation_row("8", "relative", "4\t2\t1\t1\t2"),
            Why::Figure("over_one"),
        ),
        (
            deviation_row("8", "relative", "+4\t1\t1\t1\t0"),
            Why::Figure("samples"),
        ),
        (
            deviation_row("8", "relative", "4\t256\t1\t1\t1"),
            Why::Figure("max"),
        ),
        (
            deviation_row("8", "relative", "4\t0\t0\t1\t0"),
            Why::Figure("max"),
        ),
        (
            deviation_row("8", "relative", "4\t1\t0.5\t2\t1"),
            Why::Figure("max"),
        ),
        (
            deviation_row("8", "relative", "4\t3\t1\t2\t0"),
            Why::Figure("max"),
        ),
        (
            deviation_row("8", "relative", "4\t1\t1\t1\t0").replace("3.2.0", "3.1.0"),
            Why::Engine(Refused::Version {
                engine: "libjpeg-turbo".to_owned(),
                reported: "3.1.0".to_owned(),
                pinned: "3.2.0".to_owned(),
            }),
        ),
        (
            deviation_row("8", "relative", "4\t1\t1\t1\t0")
                .replace("zune-jpeg\t0.5.17", "jpegli\t0.12.0"),
            Why::Kind {
                engine: "jpegli".to_owned(),
                kind: "atomos",
            },
        ),
        (
            deviation_row("8", "relative", "4\t1\t1\t1\t0")
                .replace("libjpeg-turbo\t3.2.0", "zune-jpeg\t0.5.17"),
            Why::Kind {
                engine: "zune-jpeg".to_owned(),
                kind: "reference",
            },
        ),
        (
            deviation_row("8", "relative", "4\t1\t1\t1\t0")
                .replace("photos/big.jpg", "photos/none.jpg"),
            Why::Picture("photos/none.jpg".to_owned()),
        ),
    ]
}

/// Verifies: REQ-FORMAT-267. Technique: fault-injection. Oracle: specification.
/// The deviations' definition (the module's documentation): each row as
/// it says, its engines pinned, of their kinds and built from the
/// archives the run names, its picture the corpus's, each read once; a
/// depth, an intent or a figure that does not read or
/// contradicts the others refused at its line, by the column that does.
#[test]
fn deviations_read_and_a_wrong_row_is_refused() {
    let engines = engines();
    let manifest = manifest();
    let run = Readings::read(RELEASES, "", &manifest, &engines).expect("a run of no readings");
    let read_back = read(
        &deviation_row("16", "relative", "12\t3\t1.5\t4\t2"),
        &engines,
        &manifest,
        &run,
    )
    .expect("a deviation");
    assert_eq!(read_back.len(), 1);
    assert_eq!(read_back[0].depth, 16);
    assert_eq!(read_back[0].intent, Intent::Relative);
    assert_eq!(read_back[0].source, "p3");
    assert_eq!(
        read_back[0].deviation,
        Deviation {
            samples: 12,
            max: 3,
            mean: 1.5,
            differing: 4,
            over_one: 2,
        }
    );
    let cases = wrong_deviations();
    for (row, why) in cases {
        let refused = read(&row, &engines, &manifest, &run).expect_err(&row);
        assert_eq!((refused.line, &refused.why), (1, &why), "{row:?}");
    }
    let good = deviation_row("8", "relative", "4\t1\t1\t1\t0");
    let twice = read(&format!("{good}{good}"), &engines, &manifest, &run).expect_err("twice");
    assert_eq!(
        (twice.line, twice.why),
        (
            2,
            Why::Again("zune-jpeg at 8 bits, relative, from p3, on photos/big.jpg".to_owned())
        )
    );
    let unbuilt = Readings::read("", "", &manifest, &engines).expect("a run of no facts");
    let refused = read(&good, &engines, &manifest, &unbuilt).expect_err("no release");
    assert_eq!(refused.why, Why::Release("zune-jpeg".to_owned()));
}

/// Verifies: REQ-FORMAT-267. Technique: boundary. Oracle: specification.
/// Cases computed by hand: files of SSIMULACRA2 60 at 1000 bytes and 80 at
/// 2000 take 1500 at 70 and 1250 at 65; a score measured exactly is its
/// file's size; the nearest settings either side are the ones read
/// between, in whatever order they come; below the least score, above the
/// largest, of one setting or of a score not finite, none. Butteraugli's
/// distance, which falls as quality rises, reads the same way.
#[test]
fn an_encoder_s_size_at_a_quality_is_read_between_its_settings() {
    let points = [(80.0, 2000), (60.0, 1000), (40.0, 600)];
    assert_eq!(size_at_quality(&points, 70.0), Some(1500.0));
    assert_eq!(size_at_quality(&points, 65.0), Some(1250.0));
    assert_eq!(size_at_quality(&points, 50.0), Some(800.0));
    assert_eq!(size_at_quality(&points, 80.0), Some(2000.0));
    assert_eq!(size_at_quality(&points, 39.9), None);
    assert_eq!(size_at_quality(&points, 80.1), None);
    assert_eq!(size_at_quality(&points[..1], 70.0), None);
    assert_eq!(size_at_quality(&points, f64::NAN), None);
    assert_eq!(size_at_quality(&[(f64::NAN, 1), (80.0, 2)], 70.0), None);
    let distances = [(1.0, 3000), (3.0, 1000)];
    assert_eq!(size_at_quality(&distances, 2.0), Some(2000.0));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-FORMAT-267. Technique: property. Oracle: invariant.
    /// The order statistics' bounds: the median and the 90th
    /// percentile lie between the least and the largest run, the median
    /// no larger than the 90th percentile, whatever the order of the runs.
    #[test]
    fn a_summary_lies_within_its_runs(
        runs in prop::collection::vec(0_u64..1_000_000_000_000, 1..64)
    ) {
        let summary = Summary::of(&runs).expect("runs");
        let least = figure(*runs.iter().min().expect("a run"));
        let most = figure(*runs.iter().max().expect("a run"));
        prop_assert!(least <= summary.median && summary.median <= summary.p90);
        prop_assert!(summary.p90 <= most);
        prop_assert_eq!(summary.runs, runs.len());
        let mut reversed = runs.clone();
        reversed.reverse();
        prop_assert_eq!(Summary::of(&reversed), Some(summary));
    }

    /// Verifies: REQ-FORMAT-267. Technique: property. Oracle: invariant.
    /// The geometric mean's definition: of one ratio given any
    /// number of times, that ratio; of a ratio and its inverse, one.
    #[test]
    fn a_geometric_mean_of_one_ratio_is_that_ratio(
        value in atomos_testkit::floats::within(0.001_f64..1000.0),
        count in 1_usize..32
    ) {
        let mean = geometric_mean(&vec![value; count]).expect("a mean");
        prop_assert!((mean - value).abs() <= value * 1e-12);
        let even = geometric_mean(&[value, 1.0 / value]).expect("a mean");
        prop_assert!((even - 1.0).abs() < 1e-12);
    }

    /// Verifies: REQ-FORMAT-267. Technique: property. Oracle: invariant.
    /// The deviation's definition: of samples against themselves
    /// nought everywhere; against any others, the same either way round,
    /// its mean no larger than its largest and its counts in order.
    #[test]
    fn a_deviation_is_symmetric_and_within_its_largest(
        pairs in prop::collection::vec((any::<u16>(), any::<u16>()), 0..256)
    ) {
        let (one, other): (Vec<u16>, Vec<u16>) = pairs.into_iter().unzip();
        let same = Deviation::of(&one, &one).expect("equal");
        prop_assert_eq!((same.max, same.differing), (0, 0));
        let either = Deviation::of(&one, &other).expect("equal");
        prop_assert_eq!(Deviation::of(&other, &one).expect("equal"), either);
        prop_assert!(either.mean <= f64::from(either.max));
        prop_assert!(either.over_one <= either.differing && either.differing <= either.samples);
    }

    /// Verifies: REQ-FORMAT-267. Technique: property. Oracle: invariant.
    /// An encoder's size at a quality between two of its settings lies
    /// between their sizes.
    #[test]
    fn a_size_at_a_quality_lies_between_its_settings(
        low in atomos_testkit::floats::within(0.0_f64..50.0),
        high in atomos_testkit::floats::within(50.5_f64..100.0),
        share in atomos_testkit::floats::within(0.0_f64..1.0),
        small in 1_u64..1_000_000,
        large in 1_u64..1_000_000,
    ) {
        let quality = low + share * (high - low);
        let size = size_at_quality(&[(low, small), (high, large)], quality).expect("between");
        let (least, most) = (figure(small.min(large)), figure(small.max(large)));
        prop_assert!(least - 1e-6 <= size && size <= most + 1e-6);
    }
}
