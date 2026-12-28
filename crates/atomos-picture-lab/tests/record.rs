// SPDX-License-Identifier: Apache-2.0

//! Measurement record 0486's figures, each computed again from the pinned
//! tables by the crate's measures: every target's figure, the JPEG decode
//! by baseline and progressive files and against each reference alone,
//! each decode target's peak memory, the lossless encoders' sizes and
//! times, the lossy encoders' sizes at equal quality, and the medians,
//! 90th percentiles and megapixels a second on the photos the record
//! names.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use atomos_picture_lab::deviation::{self, Deviated};
use atomos_picture_lab::engines::Engines;
use atomos_picture_lab::manifest::Manifest;
use atomos_picture_lab::measures::{Summary, megapixels_per_second, size_at_quality};
use atomos_picture_lab::readings::{Output, Reading, Readings, Task};
use atomos_picture_lab::targets::{self, Measure, Target};

/// The figures as record 0486 gives them, line by line: what the record's
/// tables print, computed from the tables.
const RECORD: &str = concat!(
    "target jpeg-decode 1.146 (125) Gap\n",
    "target jpeg-decode-half 1.753 (29) Gap\n",
    "target jpeg-decode-quarter 1.506 (29) Gap\n",
    "target jpeg-decode-eighth 1.478 (29) Gap\n",
    "target jpeg-encode -- (0) Pending\n",
    "target png-decode 0.839 (35) Met\n",
    "target png-encode-fast 0.947 (3) Met\n",
    "target png-encode-balanced 3.020 (3) Gap\n",
    "target webp-decode-lossy 3.286 (7) Gap\n",
    "target webp-decode-lossy-alpha 2.400 (1) Gap\n",
    "target webp-decode-lossless 1.041 (8) Gap\n",
    "target webp-decode-lossless-alpha 0.848 (1) Met\n",
    "target gif-decode -- (0) Pending\n",
    "target jxl-decode -- (0) Pending\n",
    "target tiff-decode -- (0) Pending\n",
    "target still-decode -- (0) Pending\n",
    "target colour-8 0.273 (4) Gap\n",
    "target colour-16 0.199 (4) Met\n",
    "target colour-8-exact 1.000 (4) Met\n",
    "target colour-16-exact 1721.000 (4) Gap\n",
    "split jpeg-decode base 0.872 (60)\n",
    "split jpeg-decode prog 1.546 (60)\n",
    "peak jpeg-decode 1.081 (125)\n",
    "peak jpeg-decode-half 2.021 (29)\n",
    "peak jpeg-decode-quarter 1.827 (29)\n",
    "peak jpeg-decode-eighth 1.659 (29)\n",
    "peak png-decode 1.375 (35)\n",
    "peak webp-decode-lossy 1.686 (7)\n",
    "peak webp-decode-lossy-alpha 1.370 (1)\n",
    "peak webp-decode-lossless 0.882 (8)\n",
    "peak webp-decode-lossless-alpha 0.487 (1)\n",
    "alone jpeg-decode libjpeg-turbo 1.025 (125)\n",
    "alone jpeg-decode jpegli 0.651 (125)\n",
    "alone jpeg-decode ffmpeg 0.771 (125)\n",
    "aside png encode-high against encode-z9 1.319 (3)\n",
    "lossless libpng encode-z1 4808064 bytes 95.76 ms\n",
    "lossless ffmpeg encode-z1 4814772 bytes 46.12 ms\n",
    "lossless libpng encode-z6 3435443 bytes 216.93 ms\n",
    "lossless ffmpeg encode-z6 3440435 bytes 167.65 ms\n",
    "lossless libpng encode-z9 3386374 bytes 986.90 ms\n",
    "lossless ffmpeg encode-z9 3415782 bytes 769.03 ms\n",
    "lossless png encode-fast 3520587 bytes 31.84 ms\n",
    "lossless png encode-balanced 3439929 bytes 523.59 ms\n",
    "lossless png encode-high 3424156 bytes 956.88 ms\n",
    "lossless libwebp encode-lossless 2613788 bytes 924.50 ms\n",
    "lossless image-webp encode-lossless 2997312 bytes 17.39 ms\n",
    "quality ffmpeg qscale ssimulacra2-70 1604442 ssimulacra2-80 -- butteraugli-1 -- (3)\n",
    "quality jpegli q ssimulacra2-70 1677178 ssimulacra2-80 2717608 butteraugli-1 2263303 (3)\n",
    "quality libjpeg-turbo q ssimulacra2-70 1976529 ssimulacra2-80 3040914 butteraugli-1 2501031 (3)\n",
    "quality libjpeg-turbo q.optimize ssimulacra2-70 1932909 ssimulacra2-80 2960544 butteraugli-1 2466742 (3)\n",
    "quality libwebp q ssimulacra2-70 1461139 ssimulacra2-80 2441135 butteraugli-1 1859637 (3)\n",
    "quality mozjpeg q ssimulacra2-70 1648210 ssimulacra2-80 2691199 butteraugli-1 2264968 (3)\n",
    "timed derived/A-24mp-q85-420-base.jpg libjpeg-turbo 76.04 ms p90 85.53 ms 315.6 MP/s (15 runs)\n",
    "timed derived/A-24mp-q85-420-base.jpg jpegli 110.39 ms p90 124.99 ms 217.4 MP/s (15 runs)\n",
    "timed derived/A-24mp-q85-420-base.jpg zune-jpeg 98.37 ms p90 110.10 ms 244.0 MP/s (15 runs)\n",
    "timed derived/A-24mp-q85-420-base.jpg ffmpeg 131.20 ms p90 136.82 ms 182.9 MP/s (15 runs)\n",
    "timed derived/A-24mp-q85-420-prog.jpg libjpeg-turbo 207.70 ms p90 211.87 ms 115.6 MP/s (15 runs)\n",
    "timed derived/A-24mp-q85-420-prog.jpg jpegli 313.10 ms p90 319.79 ms 76.7 MP/s (15 runs)\n",
    "timed derived/A-24mp-q85-420-prog.jpg zune-jpeg 256.05 ms p90 284.45 ms 93.7 MP/s (15 runs)\n",
    "timed derived/A-24mp-q85-420-prog.jpg ffmpeg 186.23 ms p90 211.58 ms 128.9 MP/s (15 runs)\n",
    "timed derived/A-24mp.png libpng 283.45 ms p90 292.88 ms 84.7 MP/s (15 runs)\n",
    "timed derived/A-24mp.png libspng 318.17 ms p90 376.98 ms 75.4 MP/s (15 runs)\n",
    "timed derived/A-24mp.png png 393.50 ms p90 510.01 ms 61.0 MP/s (15 runs)\n",
    "timed derived/A-24mp.png ffmpeg 320.15 ms p90 348.64 ms 75.0 MP/s (15 runs)\n",
    "timed derived/A-12mp-q75.webp libwebp 87.98 ms p90 97.29 ms 136.5 MP/s (15 runs)\n",
    "timed derived/A-12mp-q75.webp image-webp 284.78 ms p90 325.71 ms 42.2 MP/s (15 runs)\n",
    "timed derived/A-12mp-q75.webp ffmpeg 120.16 ms p90 127.65 ms 99.9 MP/s (15 runs)\n",
);

/// The pinned run and its deviations.
fn pinned() -> (Engines, Readings, Vec<Deviated>) {
    let manifest = Manifest::pinned().expect("the pinned manifest");
    let engines = Engines::pinned().expect("the pinned engines");
    let readings = Readings::pinned(&manifest, &engines).expect("the pinned run");
    let deviations = deviation::read(deviation::DEVIATIONS, &engines, &manifest, &readings)
        .expect("the pinned deviations");
    (engines, readings, deviations)
}

/// `figure` to three decimals, or `--`.
fn three_places(figure: Option<f64>) -> String {
    figure.map_or_else(|| "--".to_owned(), |figure| format!("{figure:.3}"))
}

/// Each target's figure and verdict, and how many pictures it weighs.
fn judged(text: &mut String, targets: &[Target], readings: &Readings, deviations: &[Deviated]) {
    for target in targets {
        let judged = targets::judge(target, readings, deviations);
        writeln!(
            text,
            "target {} {} ({}) {:?}",
            target.name,
            three_places(judged.figure),
            judged.pictures.len(),
            judged.verdict
        )
        .expect("written");
    }
}

/// `target` judged on the pictures one of whose path's parts is `word`
/// alone, and by `measure`, its gap set aside.
fn narrowed(target: &Target, word: Option<&str>, measure: Measure) -> Target {
    let mut narrowed = target.clone();
    if let Some(word) = word {
        narrowed.pictures = Some(word.to_owned());
    }
    narrowed.measure = measure;
    narrowed.gap = None;
    narrowed.ceiling = None;
    narrowed
}

/// The JPEG decode by baseline and progressive files, and each decode
/// target's peak memory.
fn split_and_peaks(text: &mut String, targets: &[Target], readings: &Readings) {
    for target in targets.iter().filter(|target| target.name == "jpeg-decode") {
        for word in ["base", "prog"] {
            let judged = targets::judge(
                &narrowed(target, Some(word), Measure::Processor),
                readings,
                &[],
            );
            writeln!(
                text,
                "split {} {word} {} ({})",
                target.name,
                three_places(judged.figure),
                judged.pictures.len()
            )
            .expect("written");
        }
    }
    for target in targets.iter().filter(|target| {
        target.engine.is_some()
            && target.measure == Measure::Processor
            && matches!(target.tasks, targets::Tasks::One(Task::Decode(_)))
    }) {
        let judged = targets::judge(&narrowed(target, None, Measure::Peak), readings, &[]);
        writeln!(
            text,
            "peak {} {} ({})",
            target.name,
            three_places(judged.figure),
            judged.pictures.len()
        )
        .expect("written");
    }
}

/// The JPEG decode against each reference alone, and the encoders'
/// slowest setting against the references' slowest level.
fn asides(text: &mut String, targets: &[Target], readings: &Readings) {
    for target in targets.iter().filter(|target| target.name == "jpeg-decode") {
        for reference in &target.references {
            let mut alone = narrowed(target, None, Measure::Processor);
            alone.references = vec![reference.clone()];
            let judged = targets::judge(&alone, readings, &[]);
            writeln!(
                text,
                "alone {} {reference} {} ({})",
                target.name,
                three_places(judged.figure),
                judged.pictures.len()
            )
            .expect("written");
        }
    }
    for target in targets
        .iter()
        .filter(|target| target.name == "png-encode-balanced")
    {
        let mut high = narrowed(target, None, Measure::Processor);
        high.tasks = targets::Tasks::One(Task::read("encode-high").expect("a task"));
        high.reference_task =
            targets::ReferenceTask::Named(Task::read("encode-z9").expect("a task"));
        let judged = targets::judge(&high, readings, &[]);
        writeln!(
            text,
            "aside png encode-high against encode-z9 {} ({})",
            three_places(judged.figure),
            judged.pictures.len()
        )
        .expect("written");
    }
}

/// Each lossless encoder's file of the 2-megapixel photo: its bytes and
/// its median processor time.
fn lossless(text: &mut String, readings: &Readings) {
    for reading in readings.readings().iter().filter(|reading| {
        matches!(reading.task, Task::Encode(_))
            && reading.ssimulacra2.is_none()
            && reading.picture == "derived/A-2mp.png"
            && reading.threads == 1
    }) {
        let summary = Summary::of(&reading.cpu).expect("a reading's runs");
        writeln!(
            text,
            "lossless {} {} {} bytes {:.2} ms",
            reading.engine,
            reading.task,
            reading.size,
            summary.median / 1e6
        )
        .expect("written");
    }
}

/// An encoder's setting without its number: `q`, `q.optimize`, `qscale`.
fn family(setting: &str) -> String {
    setting.chars().filter(|c| !c.is_ascii_digit()).collect()
}

/// Each lossy encoder's bytes over the pictures at SSIMULACRA2 70 and 80
/// and at Butteraugli's distance 1, read between its settings; `--` where
/// its settings do not bracket the score on every picture.
fn equal_quality(text: &mut String, readings: &Readings) {
    let mut points: BTreeMap<(String, String), BTreeMap<String, Vec<&Reading>>> = BTreeMap::new();
    for reading in readings.readings() {
        if let (Task::Encode(setting), Some(_)) = (&reading.task, reading.ssimulacra2) {
            points
                .entry((reading.engine.clone(), family(setting)))
                .or_default()
                .entry(reading.picture.clone())
                .or_default()
                .push(reading);
        }
    }
    for ((engine, family), pictures) in &points {
        let mut line = format!("quality {engine} {family}");
        let scored = [
            ("ssimulacra2-70", 70.0, true),
            ("ssimulacra2-80", 80.0, true),
            ("butteraugli-1", 1.0, false),
        ];
        for (name, quality, by_ssimulacra2) in scored {
            let sizes: Option<Vec<f64>> = pictures
                .values()
                .map(|files| {
                    let points: Vec<(f64, u64)> = files
                        .iter()
                        .filter_map(|file| {
                            let score = if by_ssimulacra2 {
                                file.ssimulacra2
                            } else {
                                file.butteraugli
                            };
                            score.map(|score| (score, file.size))
                        })
                        .collect();
                    size_at_quality(&points, quality)
                })
                .collect();
            let sum = sizes.map(|sizes| sizes.iter().sum::<f64>());
            let shown = sum.map_or_else(|| "--".to_owned(), |sum| format!("{sum:.0}"));
            write!(line, " {name} {shown}").expect("written");
        }
        writeln!(text, "{line} ({})", pictures.len()).expect("written");
    }
}

/// The photos the record times each engine on, by task and output.
const TIMED: [(&str, Output, &str); 4] = [
    ("decode", Output::Rgb8, "derived/A-24mp-q85-420-base.jpg"),
    ("decode", Output::Rgb8, "derived/A-24mp-q85-420-prog.jpg"),
    ("decode", Output::Native, "derived/A-24mp.png"),
    ("decode", Output::Rgb8, "derived/A-12mp-q75.webp"),
];

/// Each engine's median and 90th percentile, in milliseconds of processor
/// time, and its megapixels a second, on the photos the record names.
fn timed(text: &mut String, readings: &Readings) {
    for (task, output, picture) in TIMED {
        let task = Task::read(task).expect("a task");
        for reading in readings.readings().iter().filter(|reading| {
            reading.task == task
                && reading.output == output
                && reading.picture == picture
                && reading.threads == 1
        }) {
            let summary = Summary::of(&reading.cpu).expect("a reading's runs");
            let speed = megapixels_per_second(reading.width, reading.height, summary.median);
            writeln!(
                text,
                "timed {picture} {} {:.2} ms p90 {:.2} ms {} MP/s ({} runs)",
                reading.engine,
                summary.median / 1e6,
                summary.p90 / 1e6,
                speed.map_or_else(|| "--".to_owned(), |speed| format!("{speed:.1}")),
                summary.runs
            )
            .expect("written");
        }
    }
}

/// Verifies: REQ-FORMAT-266, REQ-FORMAT-267, REQ-FORMAT-268. Technique: scenario. Oracle: approved.
/// Record 0486's figures, approved as the record gives them: each computed
/// from the pinned tables by the crate's measures and targets, so that no
/// figure of the record comes from code outside the repository.
#[test]
fn the_record_s_figures_are_the_tables() {
    let (engines, readings, deviations) = pinned();
    let targets = targets::pinned(&engines).expect("the pinned targets");
    let mut text = String::new();
    judged(&mut text, &targets, &readings, &deviations);
    split_and_peaks(&mut text, &targets, &readings);
    asides(&mut text, &targets, &readings);
    lossless(&mut text, &readings);
    equal_quality(&mut text, &readings);
    timed(&mut text, &readings);
    assert_eq!(text, RECORD, "the record's figures:\n{text}");
}
