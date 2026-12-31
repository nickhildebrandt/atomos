// SPDX-License-Identifier: Apache-2.0

//! The search's latency at a million names, held to measurement 0151's
//! figures (roadmap M22.48): a query of three characters or more in about
//! 5 ms, a single character in 60 to 75 ms. A latency on the wall clock is
//! a measurement, run on a machine reserved for it and recorded, never a
//! gate (CONTRIBUTING §7a): ignored here, run by hand on a build VM in
//! release, its median and 99th percentile recorded in measurement 0151.

use std::time::Instant;

use atomos_matching::Pattern;
use atomos_search::names::{Kind, Names, ROOT};
use atomos_search_interface::RESULTS;
use atomos_statistics::{BudgetSequence, Level, Sample};
use atomos_syscall_process::random::Seeded;

/// The words names are made of: measurement 0151's forty, five of them
/// with accents or `\u{DF}`, so that one name in four or so takes the
/// folding's slow path.
const WORDS: &[&str] = &[
    "report",
    "invoice",
    "photo",
    "holiday",
    "budget",
    "draft",
    "final",
    "notes",
    "meeting",
    "project",
    "atlas",
    "garden",
    "recipe",
    "letter",
    "contract",
    "scan",
    "music",
    "album",
    "track",
    "video",
    "backup",
    "config",
    "module",
    "index",
    "test",
    "main",
    "library",
    "paper",
    "thesis",
    "chapter",
    "Stra\u{df}e",
    "caf\u{e9}",
    "R\u{e9}sum\u{e9}",
    "\u{fc}bersicht",
    "na\u{ef}ve",
    "plan",
    "map",
    "data",
    "export",
    "import",
];

/// Measurement 0151's twelve extensions.
const EXTENSIONS: &[&str] = &[
    "txt", "pdf", "odt", "jpg", "png", "rs", "md", "flac", "mp4", "json", "c", "h",
];

/// A place among `count` drawn from `random`.
fn place(random: &mut Seeded, count: usize) -> usize {
    let most = u64::try_from(count - 1).unwrap_or(u64::MAX);
    usize::try_from(random.up_to(most)).unwrap_or(0)
}

/// An index of `count` names shaped like a home: measurement 0151's
/// corpus, one name in eight a directory, drawn from the workspace's
/// seeded stream from a fixed seed -- the same corpus every run.
fn corpus(count: usize) -> Names {
    let mut random = Seeded::new(0x9E37_79B9_7F4A_7C15);
    let mut names = Names::new();
    let mut directories = vec![ROOT];
    let mut made = 0;
    while made < count {
        let parent = directories[place(&mut random, directories.len())];
        let name = if random.up_to(7) == 0 {
            format!(
                "{} {}",
                WORDS[place(&mut random, WORDS.len())],
                random.up_to(999)
            )
        } else {
            format!(
                "{}_{}-{}.{}",
                WORDS[place(&mut random, WORDS.len())],
                WORDS[place(&mut random, WORDS.len())],
                random.up_to(9999),
                EXTENSIONS[place(&mut random, EXTENSIONS.len())]
            )
        };
        let kind = if name.contains('.') {
            Kind::File
        } else {
            Kind::Directory
        };
        if let Some(node) = names.insert(parent, name.as_bytes(), kind) {
            if kind == Kind::Directory {
                directories.push(node);
            }
            made += 1;
        }
    }
    names
}

/// The median and the 99th percentile of `samples`, in milliseconds, by
/// the one definition of a quantile ([`Sample::quantile`], Hyndman and
/// Fan's eighth), each with whether its confidence sequence over the
/// samples decided it against its bound in `bounds` -- the median's, the
/// 99th percentile's -- or it is judged by its point alone (decision 0343
/// as amended 2026-12-28).
fn quantiles(samples: &[f64], bounds: (f64, f64)) -> [(f64, &'static str); 2] {
    let sample = Sample::new(samples).expect("latencies, each finite");
    let how = |level, bound| {
        BudgetSequence::of_set(level, bound, samples)
            .expect("latencies, each finite")
            .said()
    };
    let tail = Level::percent::<99>();
    [
        (sample.median(), how(Level::MEDIAN, bounds.0)),
        (sample.quantile(tail), how(tail, bounds.1)),
    ]
}

/// The latency of each of `typed`, `runs` times over, at the result set's
/// bound: every sample, in milliseconds.
fn latencies(names: &Names, typed: &[&str], runs: usize) -> Vec<f64> {
    let mut samples = Vec::new();
    for _ in 0..runs {
        for text in typed {
            let pattern = Pattern::new(text).expect("a pattern");
            let started = Instant::now();
            let hits = names.search(&pattern, RESULTS);
            samples.push(started.elapsed().as_secs_f64() * 1e3);
            assert!(hits.len() <= RESULTS);
        }
    }
    samples
}

/// Requirement: a keystroke's search of a million names within measurement
/// 0151's figures (roadmap M22.48; decision 0205). Technique: a
/// measurement over a seeded corpus, 320 samples of queries of three
/// characters or more and 300 of single characters. Oracle: 0151's
/// recorded figures as the bound -- a median of 5 ms and of 75 ms, a 99th
/// percentile within a frame (16 ms) and twice the median's bound.
#[test]
#[ignore = "a measurement: run it with --ignored when the names index's search changes, in release on a build VM"]
fn a_search_of_a_million_names_is_within_measurement_0151_s_figures() {
    let names = corpus(1_000_000);
    let words = latencies(
        &names,
        &[
            "rep",
            "report",
            "report 2026",
            "caf",
            "strasse",
            "resume final",
            "xyzq",
            "invoice draft",
        ],
        40,
    );
    let characters = latencies(&names, &["a", "e"], 150);
    let [(words_median, words_median_how), (words_99, words_99_how)] =
        quantiles(&words, (5.0, 16.0));
    let [
        (characters_median, characters_median_how),
        (characters_99, characters_99_how),
    ] = quantiles(&characters, (75.0, 150.0));
    println!(
        "a million names: three characters or more, median {words_median:.2} ms \
         ({words_median_how}), 99th percentile {words_99:.2} ms ({words_99_how}) (320 samples); \
         one character, median {characters_median:.2} ms ({characters_median_how}), 99th \
         percentile {characters_99:.2} ms ({characters_99_how}) (300 samples)"
    );
    assert!(words_median <= 5.0, "{words_median} ms, {words_median_how}");
    assert!(words_99 <= 16.0, "{words_99} ms, {words_99_how}");
    assert!(
        characters_median <= 75.0,
        "{characters_median} ms, {characters_median_how}"
    );
    assert!(
        characters_99 <= 150.0,
        "{characters_99} ms, {characters_99_how}"
    );
}
