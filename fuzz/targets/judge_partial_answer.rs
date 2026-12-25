// SPDX-License-Identifier: Apache-2.0

//! An answer to a request for part of a file as the fetch scheduler judges
//! it (§7: every parser boundary; PF-3): the status and `Content-Range` a
//! host sends, against what was asked. Whatever the numbers -- a range
//! ending at the last byte a `u64` holds, a size of nothing, a range asked
//! from past its end -- the judgement ends without a panic, and says a range
//! is the one asked, or the file whole, only where the answer says so.
//!
//! Checksums: none.

use atomos_oci::fetch::range::{self, Answer, Asked, Span};

/// The input's first eight bytes after `at` as a number, zero where it ends.
fn number(data: &[u8], at: usize) -> u64 {
    let mut bytes = [0u8; 8];
    for (index, byte) in data.iter().skip(at).take(8).enumerate() {
        bytes[index] = *byte;
    }
    u64::from_le_bytes(bytes)
}

/// One run: a status, a span, where its partial file ends, the file's size
/// and whether a range was asked, then the header's value.
fn exercise(data: &[u8]) {
    const HEAD: usize = 2 + 8 * 4 + 1;
    let status = u16::from_le_bytes([
        data.first().copied().unwrap_or(0),
        data.get(1).copied().unwrap_or(0),
    ]);
    let (start, end) = (number(data, 2), number(data, 10));
    let asked = Asked {
        span: Span { start, end },
        from: number(data, 18),
        size: number(data, 26),
        ranged: data.get(34).is_some_and(|byte| byte & 1 == 1),
    };
    let header = data
        .get(HEAD..)
        .and_then(|rest| std::str::from_utf8(rest).ok());
    let answer = range::judged(status, header, &asked);
    let read = header.map(range::read);
    match answer {
        Answer::Range => {
            assert!(status == 206 && asked.ranged, "{status} {asked:?}");
            let Some(Ok(range)) = read else {
                panic!("a range without a Content-Range that reads: {header:?}");
            };
            assert_eq!(range.first, asked.from, "{header:?}");
            assert_eq!(
                range.last.checked_add(1),
                Some(asked.span.end),
                "{header:?}"
            );
            assert!(
                range.size.is_none_or(|size| size == asked.size),
                "{header:?}"
            );
        }
        Answer::Whole => {
            assert_eq!(asked.span.start, 0, "the whole file for a later span");
            assert!(
                status == 200 || (status == 206 && !asked.ranged),
                "{status} {asked:?}"
            );
        }
        Answer::Missing => assert!(matches!(status, 404 | 410), "{status}"),
        Answer::Unranged | Answer::Again | Answer::Refused => {}
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("judge_partial_answer: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
