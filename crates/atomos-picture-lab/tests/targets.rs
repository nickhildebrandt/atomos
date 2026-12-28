// SPDX-License-Identifier: Apache-2.0

//! The targets: each read as its row says, each kind of wrong row refused,
//! and a run's readings and deviations judged against them -- every
//! verdict, on figures computed by hand.

mod common;

use atomos_picture_lab::deviation::{Deviated, Deviation};
use atomos_picture_lab::readings::{Intent, Output, Readings, Scale, Task};
use atomos_picture_lab::targets::{
    Gap, Measure, ReferenceTask, Target, Tasks, Verdict, Why, judge, read,
};
use atomos_tsv::Misfit;

use common::{RELEASES, engines, manifest, reading, runs};

/// The photo and the suite file of the small lab.
const PHOTO: &str = "photos/big.jpg";
const SUITE: &str = "suite/basn0g01.png";

/// The run the targets are judged on, each median by hand (`runs` of one
/// step-free time): on the photo, zune-jpeg decodes in 1000 ns,
/// libjpeg-turbo in 2000, jpegli in 1250 (a ratio of 0.8 to the least); on
/// the suite file zune-jpeg in 1000, libjpeg-turbo in 800 (1.25), jpegli
/// not measured; at half the photo's size zune-jpeg in 500 and
/// libjpeg-turbo in 1000 (0.5). With eight threads zune-jpeg takes 100 and
/// libjpeg-turbo 50, which no target of one thread weighs. zune-jpeg peaks
/// at 50 bytes on the photo, libjpeg-turbo at 100 (0.5). zune-jpeg encodes
/// the photo at q85 in 3000; libjpeg-turbo at q85 in 6000 and at q90 in
/// 1500.
fn readings() -> Readings {
    let zune = ("zune-jpeg", "0.5.17");
    let turbo = ("libjpeg-turbo", "3.2.0");
    let jpegli = ("jpegli", "0.12.0");
    let at = |time: u64| runs(time, 0, 15);
    let text = [
        reading(zune, ("decode", "rgb8", PHOTO), 1, &at(1000), "50"),
        reading(turbo, ("decode", "rgb8", PHOTO), 1, &at(2000), "100"),
        reading(jpegli, ("decode", "rgb8", PHOTO), 1, &at(1250), "-"),
        reading(zune, ("decode", "rgb8", SUITE), 1, &at(1000), "-"),
        reading(turbo, ("decode", "rgb8", SUITE), 1, &at(800), "-"),
        reading(zune, ("decode-half", "rgb8", PHOTO), 1, &at(500), "-"),
        reading(turbo, ("decode-half", "rgb8", PHOTO), 1, &at(1000), "-"),
        reading(zune, ("decode", "rgb8", PHOTO), 8, &at(100), "-"),
        reading(turbo, ("decode", "rgb8", PHOTO), 8, &at(50), "-"),
        reading(turbo, ("decode", "yuv", PHOTO), 1, &at(10), "-"),
        reading(zune, ("encode-q85", "file", PHOTO), 1, &at(3000), "-"),
        reading(turbo, ("encode-q85", "file", PHOTO), 1, &at(6000), "-"),
        reading(turbo, ("encode-q90", "file", PHOTO), 1, &at(1500), "-"),
        RELEASES.to_owned(),
    ]
    .concat();
    Readings::read(&text, "", &manifest(), &engines()).expect("the run")
}

/// The target of `row`, the one row of its table.
fn target(row: &str) -> Target {
    let mut targets = read(row, &engines()).expect(row);
    assert_eq!(targets.len(), 1);
    targets.remove(0)
}

/// A row of the targets table: zune-jpeg's `task` on `pictures` to
/// `output` against libjpeg-turbo and jpegli at `reference_task`, by
/// `measure`, within `bound`, with `gap` -- its ceiling 9 where one is
/// named.
fn row(
    (task, pictures, output): (&str, &str, &str),
    reference_task: &str,
    measure: &str,
    bound: &str,
    gap: &str,
) -> String {
    let ceiling = if gap == "-" { "-" } else { "9" };
    format!(
        "t\tzune-jpeg\t{task}\t{pictures}\t{output}\tlibjpeg-turbo,jpegli\t{reference_task}\t{measure}\t{bound}\t{ceiling}\t04-jpegadopt\t{gap}\n"
    )
}

/// Verifies: REQ-FORMAT-268. Technique: partition. Oracle: specification.
/// The columns' forms partitioned; the targets' definition (the module's
/// documentation) gives each target as its row says.
#[test]
fn every_target_reads_as_its_row_says() {
    let one = target(&row(
        ("decode", "lossless", "rgb8"),
        "=",
        "cpu",
        "0.95",
        "-",
    ));
    assert_eq!(one.name, "t");
    assert_eq!(one.engine.as_deref(), Some("zune-jpeg"));
    assert_eq!(one.tasks, Tasks::One(Task::Decode(Scale::Whole)));
    assert_eq!(one.pictures.as_deref(), Some("lossless"));
    assert_eq!(one.output, Output::Rgb8);
    assert_eq!(one.references, ["libjpeg-turbo", "jpegli"]);
    assert_eq!(one.reference_task, ReferenceTask::Same);
    assert_eq!(one.measure, Measure::Processor);
    assert!((one.bound - 0.95).abs() < f64::EPSILON);
    assert_eq!(one.ceiling, None);
    assert_eq!(one.block, "04-jpegadopt");
    assert_eq!(one.gap, None);
    let every = target(&row(
        ("transform-8-*", "*", "rgb16"),
        "encode-z6",
        "peak",
        "2",
        "the cause, in words -- 05-x",
    ));
    assert_eq!(every.tasks, Tasks::Beginning("transform-8-".to_owned()));
    assert_eq!(every.pictures, None);
    assert_eq!(
        every.reference_task,
        ReferenceTask::Named(Task::Encode("z6".to_owned()))
    );
    assert_eq!(every.measure, Measure::Peak);
    assert_eq!(every.ceiling, Some(9.0));
    assert_eq!(
        every.gap,
        Some(Gap {
            cause: "the cause, in words".to_owned(),
            block: "05-x".to_owned(),
        })
    );
    let none = target(
        &row(
            ("decode", "*", "rgb8"),
            "=",
            "cpu",
            "1",
            "no codec yet -- 05-x",
        )
        .replace("\tzune-jpeg\t", "\t-\t")
        .replace("\t9\t04", "\t-\t04"),
    );
    assert_eq!((none.engine, none.ceiling), (None, None));
    assert!(
        every
            .tasks
            .hold(&Task::read("transform-8-relative-p3").expect("a task"))
    );
    assert!(
        !every
            .tasks
            .hold(&Task::read("transform-16-relative-p3").expect("a task"))
    );
}

/// Wrong rows of the targets beside the good row `good`: where each is
/// refused, and why.
fn wrong_targets(good: &str) -> Vec<(String, usize, Why)> {
    let mut cases = vec![
        (format!("{good}{good}"), 2, Why::Twice("t".to_owned())),
        (good.replacen("t\t", "T\t", 1), 1, Why::Name("T".to_owned())),
        (
            good.replace("zune-jpeg", "Zune"),
            1,
            Why::Engine {
                engine: "Zune".to_owned(),
                kind: "atomos",
            },
        ),
        (
            good.replace("\tzune-jpeg\t", "\tlibjpeg-turbo\t"),
            1,
            Why::Engine {
                engine: "libjpeg-turbo".to_owned(),
                kind: "atomos",
            },
        ),
        (
            good.replace(",jpegli", ",Jpegli"),
            1,
            Why::Engine {
                engine: "Jpegli".to_owned(),
                kind: "reference",
            },
        ),
        (
            good.replace(",jpegli", ",zune-jpeg"),
            1,
            Why::Engine {
                engine: "zune-jpeg".to_owned(),
                kind: "reference",
            },
        ),
        (good.replace("\tzune-jpeg\t", "\t-\t"), 1, Why::Engineless),
        (
            good.replace("libjpeg-turbo,jpegli", "-"),
            1,
            Why::Referenceless,
        ),
        (
            good.replace("\t-\n", "\ta cause and no block\n"),
            1,
            Why::Gap("a cause and no block".to_owned()),
        ),
        (
            good.replace("\t-\n", "\ta cause -- 05 x\n"),
            1,
            Why::Gap("a cause -- 05 x".to_owned()),
        ),
        (
            good.replace("\t-\n", "\t -- 05-x\n"),
            1,
            Why::Gap(" -- 05-x".to_owned()),
        ),
        (
            good.replace("04-jpegadopt", "04 jpegadopt"),
            1,
            Why::Name("04 jpegadopt".to_owned()),
        ),
    ];
    cases.extend(wrong_columns(good));
    cases
}

/// Wrong rows of the targets beside the good row `good` by a column's
/// form: the tasks, the output, the measure, the bound and the row's.
fn wrong_columns(good: &str) -> Vec<(String, usize, Why)> {
    vec![
        (
            good.replace("\tdecode\t", "\t*\t"),
            1,
            Why::Task("*".to_owned()),
        ),
        (
            good.replace("\tdecode\t", "\tresize\t"),
            1,
            Why::Task("resize".to_owned()),
        ),
        (
            good.replace("\t=\t", "\tencode-\t"),
            1,
            Why::Task("encode-".to_owned()),
        ),
        (
            good.replace("\trgb8\t", "\trgb\t"),
            1,
            Why::Output("rgb".to_owned()),
        ),
        (
            good.replace("\tcpu\t", "\twall\t"),
            1,
            Why::Measure("wall".to_owned()),
        ),
        (
            good.replace("\t1\t-\t04", "\t0\t-\t04"),
            1,
            Why::Bound("0".to_owned()),
        ),
        (
            good.replace("\t1\t-\t04", "\tinf\t-\t04"),
            1,
            Why::Bound("inf".to_owned()),
        ),
        (
            good.replace("\t-\n", "\ta cause -- 05-x\n"),
            1,
            Why::Ceiling("-".to_owned()),
        ),
        (
            good.replace("\t1\t-\t04", "\t1\t1\t04")
                .replace("\t-\n", "\ta cause -- 05-x\n"),
            1,
            Why::Ceiling("1".to_owned()),
        ),
        (
            good.replace("\t1\t-\t04", "\t1\tx\t04")
                .replace("\t-\n", "\ta cause -- 05-x\n"),
            1,
            Why::Ceiling("x".to_owned()),
        ),
        (
            good.replace("\t1\t-\t04", "\t1\t2\t04"),
            1,
            Why::Ceiling("2".to_owned()),
        ),
        (
            "t\tzune-jpeg\n".to_owned(),
            1,
            Why::Form(Misfit::Missing("task")),
        ),
    ]
}

/// Verifies: REQ-FORMAT-268. Technique: fault-injection. Oracle: specification.
/// A wrong row of each kind; the targets' definition refuses the first at
/// its line, with why: among them an engine not pinned or not of its
/// column's kind, a target with no engine and no gap, and a gap that names
/// no block.
#[test]
fn a_wrong_target_is_refused_at_its_line() {
    let good = row(("decode", "*", "rgb8"), "=", "cpu", "1", "-");
    let cases = wrong_targets(&good);
    for (text, line, why) in cases {
        let refused = read(&text, &engines()).expect_err(&text);
        assert_eq!((refused.line, &refused.why), (line, &why), "{text:?}");
    }
}

/// Whether `found` is `expected` within the rounding of a few steps.
fn near(found: Option<f64>, expected: f64) -> bool {
    found.is_some_and(|found| (found - expected).abs() < 1e-9)
}

/// Verifies: REQ-FORMAT-268. Technique: decision-table, partition. Oracle: specification.
/// The rules over the ratio against the bound and a gap named or not; the
/// pictures, the threads, the outputs, the tasks and the measures
/// partitioned. Ratios computed by hand from the run's medians (see
/// `readings`): per picture the atomos engine's over the least
/// reference's, of one thread and the same output; their geometric mean;
/// the verdict by the table of the module's documentation.
#[test]
fn a_target_is_judged_on_the_readings_by_hand() {
    let readings = readings();
    let decode = |pictures: &str, bound: &str, gap: &str| {
        judge(
            &target(&row(("decode", pictures, "rgb8"), "=", "cpu", bound, gap)),
            &readings,
            &[],
        )
    };
    // 0.8 on the photo, 1.25 on the suite file: a geometric mean of 1.
    let met = decode("*", "1.05", "-");
    assert!(near(met.figure, 1.0), "{met:?}");
    assert_eq!(met.verdict, Verdict::Met);
    assert_eq!(met.pictures.len(), 2);
    assert!(near(
        met.pictures
            .get(&(PHOTO.to_owned(), "decode".to_owned()))
            .copied(),
        0.8
    ));
    assert!(near(
        met.pictures
            .get(&(SUITE.to_owned(), "decode".to_owned()))
            .copied(),
        1.25
    ));
    let gap = "a cause -- 05-x";
    assert_eq!(decode("*", "1.05", gap).verdict, Verdict::Overstated);
    assert_eq!(decode("*", "0.95", "-").verdict, Verdict::Missed);
    assert_eq!(decode("*", "0.95", gap).verdict, Verdict::Gap);
    // Past the ceiling of its gap: 1 against a ceiling of 0.99.
    let past = target(
        &row(("decode", "*", "rgb8"), "=", "cpu", "0.95", gap).replace("\t9\t04", "\t0.99\t04"),
    );
    assert_eq!(judge(&past, &readings, &[]).verdict, Verdict::Missed);
    // The suite file alone, by a part of its path; a part's piece is no
    // part.
    let suite = decode("suite", "1.3", "-");
    assert!(near(suite.figure, 1.25), "{suite:?}");
    let photo = decode("big", "1", "-");
    assert!(near(photo.figure, 0.8), "{photo:?}");
    assert_eq!(decode("ig", "1", "-").verdict, Verdict::Unmeasured);
    // No picture of the target measured.
    let pending = decode("none", "1", "not yet run -- 05-x");
    assert_eq!((pending.figure, pending.verdict), (None, Verdict::Pending));
    assert_eq!(decode("none", "1", "-").verdict, Verdict::Unmeasured);
    // The atomos engine measured on the suite file, no reference of the
    // target beside it: pending is no longer what the run says.
    let unmatched = judge(
        &target(
            &row(("decode", "suite", "rgb8"), "=", "cpu", "1", gap)
                .replace("libjpeg-turbo,jpegli", "jpegli"),
        ),
        &readings,
        &[],
    );
    assert_eq!(
        (unmatched.figure, unmatched.verdict),
        (None, Verdict::Unmatched)
    );
    // Every decode: 0.8, 1.25 and at half size 0.5, the cube root of 0.5.
    let every = judge(
        &target(&row(("decode*", "*", "rgb8"), "=", "cpu", "1", "-")),
        &readings,
        &[],
    );
    assert!(near(every.figure, 0.5_f64.cbrt()), "{every:?}");
    assert_eq!(every.pictures.len(), 3);
    // Peak memory: 50 over 100 on the photo; on the suite file none.
    let peak = judge(
        &target(&row(("decode", "*", "rgb8"), "=", "peak", "0.6", "-")),
        &readings,
        &[],
    );
    assert!(near(peak.figure, 0.5), "{peak:?}");
    assert_eq!(peak.pictures.len(), 1);
    // An encoder at q85 against the references' q90: 3000 over 1500.
    let encode = judge(
        &target(&row(
            ("encode-q85", "*", "file"),
            "encode-q90",
            "cpu",
            "1",
            gap,
        )),
        &readings,
        &[],
    );
    assert!(near(encode.figure, 2.0), "{encode:?}");
    assert_eq!(encode.verdict, Verdict::Gap);
    // Planes against planes: no atomos reading of them.
    let planes = judge(
        &target(&row(("decode", "*", "yuv"), "=", "cpu", "1", "-")),
        &readings,
        &[],
    );
    assert_eq!(planes.verdict, Verdict::Unmeasured);
    for (verdict, holds) in [
        (Verdict::Met, true),
        (Verdict::Gap, true),
        (Verdict::Pending, true),
        (Verdict::Missed, false),
        (Verdict::Overstated, false),
        (Verdict::Unmeasured, false),
        (Verdict::Unmatched, false),
    ] {
        assert_eq!(verdict.holds(), holds, "{verdict:?}");
    }
    for measure in [Measure::Processor, Measure::Peak, Measure::Deviation] {
        assert_eq!(Measure::named(measure.word()), Some(measure));
    }
}

/// Verifies: REQ-FORMAT-268. Technique: partition. Oracle: specification.
/// The targets' definition: a target with no atomos engine may name no
/// reference yet and stays pending; a target's pictures may be several
/// words, any of which a part of a path matches; a figure of nought
/// weighs nothing, so the least positive reference stands.
#[test]
fn pending_targets_word_lists_and_noughts_are_held() {
    let readings = readings();
    let pending = target(
        &row(
            ("decode", "tif,tiff", "rgb8"),
            "=",
            "cpu",
            "1",
            "no reference yet -- 05-x",
        )
        .replace("\tzune-jpeg\t", "\t-\t")
        .replace("libjpeg-turbo,jpegli", "-")
        .replace("\t9\t04", "\t-\t04"),
    );
    assert_eq!(
        (pending.engine.as_deref(), pending.references.len()),
        (None, 0)
    );
    assert_eq!(judge(&pending, &readings, &[]).verdict, Verdict::Pending);
    let both = judge(
        &target(&row(
            ("decode", "suite,big", "rgb8"),
            "=",
            "cpu",
            "1.05",
            "-",
        )),
        &readings,
        &[],
    );
    assert_eq!(both.pictures.len(), 2, "{both:?}");
    // A peak of nought on the photo, jpegli's, beside libjpeg-turbo's 100.
    let at = |time: u64| runs(time, 0, 15);
    let text = [
        reading(
            ("zune-jpeg", "0.5.17"),
            ("decode", "rgb8", PHOTO),
            1,
            &at(1000),
            "50",
        ),
        reading(
            ("libjpeg-turbo", "3.2.0"),
            ("decode", "rgb8", PHOTO),
            1,
            &at(2000),
            "100",
        ),
        reading(
            ("jpegli", "0.12.0"),
            ("decode", "rgb8", PHOTO),
            1,
            &at(1250),
            "0",
        ),
        RELEASES.to_owned(),
    ]
    .concat();
    let noughts = Readings::read(&text, "", &manifest(), &engines()).expect("the run");
    let peak = judge(
        &target(&row(("decode", "*", "rgb8"), "=", "peak", "0.6", "-")),
        &noughts,
        &[],
    );
    assert!(near(peak.figure, 0.5), "{peak:?}");
}

/// A deviation of zune-jpeg, standing in for a colour engine, from
/// `reference` at `depth` and `intent` from `source` on the photo, at most
/// `max` code values.
fn deviated(reference: &str, (depth, intent, source): (u8, Intent, &str), max: u32) -> Deviated {
    Deviated {
        engine: "zune-jpeg".to_owned(),
        version: "0.5.17".to_owned(),
        reference: reference.to_owned(),
        reference_version: "3.2.0".to_owned(),
        depth,
        intent,
        source: source.to_owned(),
        picture: PHOTO.to_owned(),
        deviation: Deviation {
            samples: 12,
            max,
            mean: 0.5,
            differing: 6,
            over_one: u64::from(max > 1),
        },
    }
}

/// Verifies: REQ-FORMAT-268. Technique: decision-table. Oracle: specification.
/// The deviation measure's rules, by hand: a target of it is judged on the
/// deviations of its engine from its references at its tasks -- per
/// picture and task the largest, over all the largest -- against its bound
/// and its gap's ceiling; a deviation from another reference, or at
/// another depth, weighs nothing, and no reading holds a deviation.
#[test]
fn a_deviation_target_is_judged_on_the_largest_deviation() {
    let relative = Intent::named("relative").expect("an intent");
    let deviations = [
        deviated("libjpeg-turbo", (16, relative, "p3"), 3),
        deviated("jpegli", (16, relative, "p3"), 1720),
        deviated("libjpeg-turbo", (16, relative, "adobergb"), 2),
        deviated("libjpeg-turbo", (8, relative, "p3"), 1),
        deviated("lcms2", (16, relative, "srgb"), 4000),
    ];
    let readings = readings();
    let colour = |task: &str, bound: &str, gap: &str| {
        target(&row((task, "*", "rgb16"), "=", "deviation", bound, gap))
    };
    let gap = "a cause -- 05-x";
    let sixteen = judge(
        &colour("transform-16-relative-p*", "1", gap),
        &readings,
        &deviations,
    );
    assert_eq!(
        (sixteen.figure, sixteen.verdict),
        (Some(1720.0), Verdict::Missed)
    );
    // Within a ceiling of 1720: the gap; per picture and task the largest.
    let mut within = colour("transform-16-*", "1", gap);
    within.ceiling = Some(1720.0);
    let judged = judge(&within, &readings, &deviations);
    assert_eq!(judged.verdict, Verdict::Gap, "{judged:?}");
    assert_eq!(
        judged.pictures.values().copied().collect::<Vec<_>>(),
        [2.0, 1720.0],
        "{judged:?}"
    );
    let eight = judge(&colour("transform-8-*", "1", "-"), &readings, &deviations);
    assert_eq!((eight.figure, eight.verdict), (Some(1.0), Verdict::Met));
    let other = judge(
        &colour("transform-16-relative-s*", "1", gap),
        &readings,
        &deviations,
    );
    assert_eq!((other.figure, other.verdict), (None, Verdict::Unmatched));
    let reading = &readings.readings()[0];
    assert_eq!(Measure::Deviation.of(reading), None);
}
