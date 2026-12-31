// SPDX-License-Identifier: Apache-2.0

//! The search's budget (the desktop rulebook's R23.19, decision 0453): the
//! first match over a million lines of history within 50 ms of processor
//! time, either way the Console searches -- up from the newest line, as a
//! query typed first searches, and down from the oldest.
//!
//! The history is the test's own, made in each run: a million lines of
//! words and numbers as a build's or a log's output has them, 4 to 120
//! bytes long, 63 on the average, in blocks of 64 KiB as a terminal's ring
//! keeps them -- about 63 MB. The query is the Console's: a literal of
//! small letters, so smart case searches it in any case, found once near
//! each end, so that each search reads all but a line of the history.
//!
//! Its counter is the processor time of the one thread that searches
//! (§5d rule 45), judged as every absolute budget is
//! (`atomos_testkit_programs::budget`): the least of nine runs alone on
//! their core, strictly on the machine reserved for the budgets. Its
//! breaker is in the test: a pass with work of twice the budget laid into
//! its span is counted at twice the budget or more, and fails as the
//! budget would.

use std::time::Duration;

use atomos_find::{Chunks, Finder, Pieces, Queries, Wrap};
use atomos_patterns::query::{Case, Syntax};
use atomos_syscall_process::random::Seeded;
use atomos_testkit_programs::budget::held::{self, Count, Held};
use atomos_testkit_programs::budget::{Absolute, Broken, Statistic};

/// The lines of the history.
const LINES: usize = 1_000_000;

/// The bytes of a block of the ring.
const BLOCK: usize = 64 << 10;

/// The query, and the line that holds it near each end.
const QUERY: &str = "the needle in the haystack";

/// The words the lines are made of.
const WORDS: &[&str] = &[
    "Compiling",
    "error",
    "warning",
    "src/main.rs",
    "-->",
    "|",
    "=",
    "note:",
    "build",
    "finished",
    "in",
    "0.42s",
    "test",
    "ok",
    "FAILED",
    "running",
    "tests",
    "GET",
    "/api/v1",
    "200",
    "404",
    "ms",
    "user",
    "session",
    "opened",
    "closed",
    "for",
    "root",
    "kernel:",
    "ready",
    "skipped",
    "key",
];

/// The budget: the first match, either way, within 50 ms of processor
/// time.
const FIRST: Absolute = Absolute {
    test: "the_first_match_over_a_million_lines_comes_within_its_budget",
    what: "the first match over a million lines, either way",
    limit: Duration::from_millis(50),
    statistic: Statistic::Least,
    count: Count { alone: 9, most: 27 },
};

/// A history of a million lines, its query near each end.
struct History {
    /// The lines, end to end.
    bytes: Vec<u8>,
    /// The offset the second line begins at.
    second: u64,
    /// The offset the last line begins at.
    last: u64,
}

impl History {
    /// The history, the same in every run.
    fn made() -> Self {
        let mut bytes = Vec::with_capacity(LINES * 64);
        let (mut second, mut last) = (0, 0);
        // The workspace's one seeded stream (§5d rule 28): the words of each
        // line and how many, the same in every run.
        let mut stream = Seeded::new(0x0453);
        let words = u64::try_from(WORDS.len() - 1).expect("a count");
        for line in 0..LINES {
            if line == 1 {
                second = bytes.len();
            }
            if line == LINES - 1 {
                last = bytes.len();
            }
            if line == 0 || line == LINES - 1 {
                bytes.extend_from_slice(b"found: ");
                bytes.extend_from_slice(QUERY.as_bytes());
                bytes.push(b'\n');
                continue;
            }
            let count = 1 + stream.up_to(15);
            for word in 0..count {
                if word > 0 {
                    bytes.push(b' ');
                }
                let index = usize::try_from(stream.up_to(words)).expect("an index");
                bytes.extend_from_slice(WORDS[index].as_bytes());
            }
            bytes.push(b'\n');
        }
        let offset = |at: usize| u64::try_from(at).expect("an offset");
        Self {
            bytes,
            second: offset(second),
            last: offset(last),
        }
    }
}

/// The processor time of both searches, the longer one's, with `laid`
/// work more in its span.
fn searched(history: &History, laid: Duration) -> u64 {
    let blocks: Vec<&[u8]> = history.bytes.chunks(BLOCK).collect();
    let ticket = Queries::new().begin();
    let mut finder = Finder::new(QUERY, Syntax::Literal, Case::Smart).expect("the query");
    let mut up = Pieces::new(&blocks);
    while up.forward() {}
    let started = held::thread_time();
    let found = finder.previous(&mut up, history.last, Wrap::Stop, &ticket);
    let upwards = held::thread_time().saturating_sub(started);
    let started = held::thread_time();
    let mut down = Pieces::new(&blocks);
    let below = finder.next(&mut down, history.second, Wrap::Stop, &ticket);
    while held::thread_time() < started + laid {}
    let downwards = held::thread_time().saturating_sub(started);
    let start = |line: u64| line + 7;
    let length = u64::try_from(QUERY.len()).expect("a length");
    assert_eq!(found, Ok(Some(start(0)..start(0) + length)));
    assert_eq!(
        below,
        Ok(Some(start(history.last)..start(history.last) + length))
    );
    u64::try_from(upwards.max(downwards).as_nanos()).unwrap_or(u64::MAX)
}

/// Verifies: R23.19. Technique: measured comparison. Oracle: budget.
#[test]
#[cfg_attr(
    coverage,
    ignore = "a performance budget: judged in a build not measured for coverage"
)]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_first_match_over_a_million_lines_comes_within_its_budget() {
    let since = held::counts();
    let runs = FIRST.runs(since, History::made, |history| {
        searched(history, Duration::ZERO)
    });
    let judged = FIRST
        .judged(&runs)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    eprintln!("{judged}");
    // The breaker: twice the budget's work laid into the span is counted,
    // and fails as the budget's runs would.
    let broken = searched(&History::made(), 2 * FIRST.limit);
    assert!(
        broken >= 2 * FIRST.nanoseconds(),
        "a pass that worked twice its budget counted {broken} ns"
    );
    assert!(matches!(
        FIRST.judged_where(
            &[Held {
                value: broken,
                alone: true
            }; 9],
            true
        ),
        Err(Broken::Over { .. })
    ));
}
