// SPDX-License-Identifier: Apache-2.0

//! Which runner find walks a person's own text with (the coordinator's
//! ruling of 2026-12-31, measurement 0587): atomos-patterns' stepped
//! runner ([`Program`]) against its fast one (`atomos_patterns::held`), on
//! what people search -- a console's history of 100,000 lines and a
//! document of 10 MB, a plain word, a word without case and a pattern of
//! alternatives -- read whole and on a screen's 200 lines.
//!
//! Each figure is the least processor time of nine runs of the one thread
//! that searches, a query typed anew each run: its program or its finder
//! made, then the first match of the text's last line found from the
//! text's start (the whole read), or every match of the screen's lines.
//! The stepped runner reads the text as one slice, the most it is given
//! (it walks no chunks); the fast one, and find as the Console searches --
//! a literal waiting for its rarest character -- the text's blocks of
//! 64 KiB. Run in a release build:
//!
//! ```text
//! cargo test --release --locked -p atomos-find --test runners -- --ignored --nocapture
//! ```

use std::ops::{ControlFlow, Range};
use std::time::Duration;

use atomos_find::{Finder, Pieces, Queries, Wrap};
use atomos_patterns::query::{self, CACHE_BYTES, Case, PROGRAM_BYTES, Syntax};
use atomos_patterns::{Limits, Program, Searched};
use atomos_syscall_process::random::Seeded;
use atomos_testkit_programs::budget::held;

/// The bytes of a block of the ring.
const BLOCK: usize = 64 << 10;

/// Runs of each, the least taken.
const RUNS: usize = 9;

/// The lines a screen shows.
const SCREEN: usize = 200;

/// A console's words, as the budget's history has them.
const CONSOLE: &str = "Compiling error warning src/main.rs --> | = note: build finished in \
                       0.42s test ok FAILED running tests GET /api/v1 200 404 ms user session \
                       opened closed for root kernel: ready skipped key";

/// A document's words, the most frequent of English prose.
const PROSE: &str = "the of and to a in that is was he for it with as his on be at by I this \
                     had not are but from or have an they which one you were her all she there \
                     would their we him been has when who will more no if out so said what up \
                     its about into than them can only other new some could time these two may \
                     then do first any my now such like our over man me even most made after \
                     also did many before must through back years where much your way well down \
                     should because each just those people Mr. how too little state good very \
                     make world still own see men work long get here between both life being \
                     under never day same another know while last might us great old year off \
                     come since against go came right used take three";

/// The last line of each text, the one the queries find.
const LAST: &[u8] = b"found: the needle in the haystack\n";

/// A text of `words`, `columns` words a line at the most, to `lines` lines
/// or `bytes` bytes, the queries' line its last.
fn written(words: &str, lines: Option<usize>, bytes: Option<usize>, columns: u64) -> Vec<u8> {
    let words: Vec<&str> = words.split(' ').collect();
    let most = u64::try_from(words.len() - 1).expect("a count");
    let mut text = Vec::new();
    // The workspace's one seeded stream (§5d rule 28): the same text in
    // every run.
    let mut stream = Seeded::new(0x0587);
    let mut line = 0;
    while lines.is_none_or(|lines| line + 1 < lines)
        && bytes.is_none_or(|bytes| text.len() + 200 < bytes)
    {
        for word in 0..=stream.up_to(columns) {
            if word > 0 {
                text.push(b' ');
            }
            let index = usize::try_from(stream.up_to(most)).expect("an index");
            text.extend_from_slice(words[index].as_bytes());
        }
        text.push(b'\n');
        line += 1;
    }
    text.extend_from_slice(LAST);
    text
}

/// The least processor time of [`RUNS`] runs of `run`, and its answer.
fn least(mut run: impl FnMut() -> Vec<usize>) -> (Duration, Vec<usize>) {
    let mut best = Duration::MAX;
    let mut answer = Vec::new();
    for _ in 0..RUNS {
        let started = held::thread_time();
        answer = run();
        best = best.min(held::thread_time().saturating_sub(started));
    }
    (best, answer)
}

/// The stepped runner's answer over `haystack`, the query made anew: the
/// first match's end, or every match's.
fn stepped(text: &str, syntax: Syntax, case: Case, haystack: &[u8], first: bool) -> Vec<usize> {
    let query = query::read(text, syntax, case).expect("a query");
    let limits = Limits {
        program: PROGRAM_BYTES,
        cache: CACHE_BYTES,
    };
    let program = Program::new(query.expression(), &limits).expect("a program");
    let mut cache = program.cache();
    let mut steps = u64::MAX;
    let mut ends = Vec::new();
    let mut at = 0;
    while at <= haystack.len()
        && let Searched::Matched(end) = program.leftmost(&mut cache, haystack, at, &mut steps)
    {
        ends.push(end);
        if first {
            break;
        }
        at = if end == at { end + 1 } else { end };
    }
    ends
}

/// find's answer over `blocks` within `span`, the query made anew: the
/// first match's end, or every match's.
fn by_find(
    text: &str,
    syntax: Syntax,
    case: Case,
    blocks: &[&[u8]],
    span: &Range<u64>,
    first: bool,
) -> Vec<usize> {
    let ticket = Queries::new().begin();
    let mut finder = Finder::new(text, syntax, case).expect("a query");
    let mut pieces = Pieces::new(blocks);
    let end = |found: Range<u64>| usize::try_from(found.end).expect("an end");
    if first {
        let found = finder.next(&mut pieces, span.start, Wrap::Stop, &ticket);
        return found.expect("a search").into_iter().map(end).collect();
    }
    let mut ends = Vec::new();
    finder
        .matches(&mut pieces, span.clone(), &ticket, |found| {
            ends.push(end(found));
            ControlFlow::Continue(())
        })
        .expect("a search");
    ends
}

/// Milliseconds, to the microsecond.
fn milliseconds(time: Duration) -> String {
    format!("{:.3}", time.as_secs_f64() * 1000.0)
}

/// Verifies: R23.19. Technique: scenario. Oracle: specification.
#[test]
#[ignore = "a measurement: run it with --ignored when the runner of a person's own text is to be chosen again"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_stepped_runner_and_the_fast_one_read_what_people_search() {
    let history = written(CONSOLE, Some(100_000), None, 15);
    let document = written(PROSE, None, Some(10 << 20), 13);
    let queries = [
        ("a plain word", "needle", Syntax::Literal, Case::Sensitive),
        (
            "a word without case",
            "needle",
            Syntax::Literal,
            Case::Insensitive,
        ),
        (
            "alternatives",
            "needle|thimble|bodkin",
            Syntax::Expression,
            Case::Sensitive,
        ),
    ];
    for (name, bytes) in [("history", &history), ("document", &document)] {
        let blocks: Vec<&[u8]> = bytes.chunks(BLOCK).collect();
        let whole = 0..u64::try_from(bytes.len()).expect("a length");
        // The screen: the text's last SCREEN lines.
        let screen = memchr::memrchr_iter(b'\n', &bytes[..bytes.len() - 1])
            .nth(SCREEN - 1)
            .map_or(0, |place| place + 1);
        let shown = u64::try_from(screen).expect("an offset")..whole.end;
        eprintln!(
            "TEXT {name}: {} bytes, {} lines, the screen {} bytes",
            bytes.len(),
            memchr::memchr_iter(b'\n', bytes).count(),
            bytes.len() - screen
        );
        for (asked, typed, syntax, case) in queries {
            // The fast runner alone reads the query as an expression: no
            // literal's wait.
            let (stepped_whole, a) = least(|| stepped(typed, syntax, case, bytes, true));
            let (fast_whole, b) =
                least(|| by_find(typed, Syntax::Expression, case, &blocks, &whole, true));
            let (find_whole, c) = least(|| by_find(typed, syntax, case, &blocks, &whole, true));
            assert!(a == b && b == c && c == [bytes.len() - LAST.len() + 17]);
            let (stepped_screen, a) =
                least(|| stepped(typed, syntax, case, &bytes[screen..], false));
            let (fast_screen, b) =
                least(|| by_find(typed, Syntax::Expression, case, &blocks, &shown, false));
            let (find_screen, c) = least(|| by_find(typed, syntax, case, &blocks, &shown, false));
            let shifted: Vec<usize> = a.iter().map(|end| end + screen).collect();
            assert!(shifted == b && b == c);
            eprintln!(
                "ROW {name} | {asked} | whole ms: stepped {}, fast {}, find {} | screen ms: \
                 stepped {}, fast {}, find {}",
                milliseconds(stepped_whole),
                milliseconds(fast_whole),
                milliseconds(find_whole),
                milliseconds(stepped_screen),
                milliseconds(fast_screen),
                milliseconds(find_screen),
            );
        }
    }
}
