// SPDX-License-Identifier: Apache-2.0

//! The ranking's budget (the desktop's rule R21.8): a keystroke into a
//! search of a thousand results -- the pattern made, the person's store
//! asked for its latches, every result matched and ranked, and the section
//! put in its order -- within half a frame at 60 Hz, counted in the
//! own time of the thread that does it (CONTRIBUTING §5d rule 45).
//!
//! The results are the hardest case a section has: a store full of uses
//! and latches, every result one of its items, and keystrokes from a single
//! character, which nearly every result holds, to a text of two terms. The
//! test build is not optimised, so that what holds here holds the shipped
//! build with a margin. The names index's scan of a person's home ranks an
//! ASCII name by `Pattern::contained_rank`'s own path, not this one, and
//! unchanged (measurement 0151).
//!
//! The breaker is in the test: each keystroke's work done eight times,
//! judged as the budget is.

use std::time::Duration;

use atomos_matching::usage::{Item, MOST_ITEMS, MOST_LATCHES, Ranked, Typing, Usage};
use atomos_matching::{Candidate, Pattern};
use atomos_statistics::{BudgetSequence, Level, Sample};
use atomos_testkit::own_time::own_time;

/// A keystroke's budget at the 95th percentile: half a frame at 60 Hz,
/// the other half the drawing's.
const KEYSTROKE: Duration = Duration::from_micros(8_333);

/// The results of the section.
const RESULTS: usize = 1000;

/// The runs, each typing [`TYPED`] keystroke by keystroke.
const RUNS: usize = 40;

/// What each run types.
const TYPED: &str = "repo note";

/// A moment of 2026, seconds since the Unix epoch.
const NOW: i64 = 1_798_000_000;

/// The words the results' names are made of.
const WORDS: [&str; 20] = [
    "Report",
    "Notes",
    "Photo",
    "Backup",
    "Project",
    "Calendar",
    "Repository",
    "Invoice",
    "Letter",
    "Budget",
    "Recipe",
    "Travel",
    "Meeting",
    "Draft",
    "Contract",
    "Garden",
    "Music",
    "Reading",
    "Plan",
    "Archive",
];

/// The results' names, each an item of its own, and their candidates.
fn results() -> Vec<(Item, Candidate, String)> {
    (0..RESULTS)
        .map(|index| {
            let name = format!(
                "{} {} {index:03}.txt",
                WORDS[index % WORDS.len()],
                WORDS[index / WORDS.len() % WORDS.len()]
            );
            let item: Item = name.parse().expect("an identifier");
            (item, Candidate::new(&name), name)
        })
        .collect()
}

/// A store full of uses and latches of `results`: a latch for each text
/// [`TYPED`] goes through, the others for texts never typed here.
fn store(results: &[(Item, Candidate, String)]) -> Usage {
    let mut usage = Usage::new();
    for index in 0..MOST_ITEMS {
        let (item, _, _) = &results[index % results.len()];
        usage.used(item, NOW - i64::try_from(index).expect("small"));
    }
    let typed: Vec<String> = (1..=TYPED.len())
        .map(|end| TYPED[..end].to_owned())
        .collect();
    let others = (0..MOST_LATCHES).map(|index| format!("x{index}"));
    for (index, text) in typed
        .into_iter()
        .chain(others)
        .take(MOST_LATCHES)
        .enumerate()
    {
        let Some(pattern) = Pattern::new(&text) else {
            continue;
        };
        let (item, candidate, _) = &results[index * 7 % results.len()];
        let found = pattern
            .fuzzy(candidate)
            .or_else(|| pattern.fuzzy(&Candidate::new(&text)))
            .expect("a match");
        let shown = usage.ranking(&pattern, NOW).relevance(item, &found);
        usage.chosen(&pattern, item, &shown, NOW);
    }
    usage
}

/// One keystroke's work, `times` over: `typed` ranked among `results` for
/// the person `usage` holds and ordered by `typing`; the result on top.
fn keystroke(
    usage: &Usage,
    typing: &mut Typing,
    results: &[(Item, Candidate, String)],
    typed: &str,
    times: usize,
) -> Option<Item> {
    let mut top = None;
    for _ in 0..times {
        let pattern = Pattern::new(typed)?;
        let ranking = usage.ranking(&pattern, NOW);
        let mut ranked: Vec<Ranked<&str>> = results
            .iter()
            .filter_map(|(item, candidate, name)| {
                let found = pattern.fuzzy(candidate)?;
                Some(Ranked {
                    item: item.clone(),
                    relevance: ranking.relevance(item, &found),
                    result: name.as_str(),
                })
            })
            .collect();
        typing.order(&pattern, &mut ranked);
        top = ranked.first().map(|first| first.item.clone());
    }
    top
}

/// What [`measured`] says: the 95th percentile, the median, whether the
/// 95th percentile's confidence sequence over the keystrokes decided it
/// against [`KEYSTROKE`] or it is judged by its point alone (decision 0343
/// as amended 2026-12-28), and every time, sorted.
type Measured = (Duration, Duration, &'static str, Vec<Duration>);

/// Each keystroke's own time over [`RUNS`] runs, each its work `times`
/// over: the 95th percentile and the median, Hyndman and Fan's
/// ([`Sample::quantile`]), how the 95th percentile was judged, and every
/// time, sorted.
fn measured(times: usize) -> Measured {
    let results = results();
    let usage = store(&results);
    let mut spent = Vec::new();
    for _ in 0..RUNS {
        let mut typing = Typing::new();
        for end in 1..=TYPED.len() {
            let (top, took) =
                own_time(|| keystroke(&usage, &mut typing, &results, &TYPED[..end], times));
            assert!(top.is_some(), "nothing found for {:?}", &TYPED[..end]);
            spent.push(took);
        }
    }
    // In the order taken, as the sequence would have seen them.
    let nanoseconds: Vec<i64> = spent
        .iter()
        .map(|took| i64::try_from(took.as_nanos()).expect("a keystroke's nanoseconds within i64"))
        .collect();
    spent.sort_unstable();
    let sample = Sample::of_integers(&nanoseconds).expect("keystrokes");
    let budget = i64::try_from(KEYSTROKE.as_nanos()).expect("a budget within i64");
    let how = BudgetSequence::of_integer_set(Level::percent::<95>(), budget, &nanoseconds).said();
    let time = |nanoseconds: i64| {
        Duration::from_nanos(u64::try_from(nanoseconds).expect("a time no less than nought"))
    };
    (
        time(sample.quantile_rounded(Level::percent::<95>())),
        time(sample.median_rounded()),
        how,
        spent,
    )
}

/// Verifies: R21.8. Technique: measured comparison (forty runs of nine
/// keystrokes, the 95th percentile). Oracle: specification -- R21.8's
/// keystroke within half a frame at 60 Hz; its breaker the work
/// done eight times.
#[test]
#[cfg_attr(
    coverage,
    ignore = "a performance budget: judged in a build not measured for coverage"
)]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_keystroke_ranks_a_thousand_results_within_its_budget() {
    let (p95, median, how, spent) = measured(1);
    assert!(
        p95 <= KEYSTROKE,
        "a keystroke took {p95:?} of own time at the 95th percentile, beyond {KEYSTROKE:?}, \
         {how}: {spent:?}"
    );
    eprintln!(
        "a keystroke among {RESULTS} results: {median:?} of own time at the median, {p95:?} at \
         the 95th percentile, within {KEYSTROKE:?}, {how}"
    );
    // The breaker: the work done eight times is counted beyond the budget.
    let (breaker, _, how, spent) = measured(8);
    assert!(
        breaker > KEYSTROKE,
        "a keystroke's work done eight times took {breaker:?} at the 95th percentile, within \
         {KEYSTROKE:?}, {how}: {spent:?}"
    );
}
