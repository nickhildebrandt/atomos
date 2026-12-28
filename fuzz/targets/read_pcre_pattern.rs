// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PATTERN-3, REQ-PATTERN-4, REQ-PATTERN-5, REQ-PATTERN-6, REQ-PATTERN-8. Technique: property. Oracle: invariant.
//! A PCRE pattern as Suricata's `pcre` and a CRS rule's `@rx` write it
//! (`atomos_patterns::pcre`, roadmap M5.254), read with the flags the
//! input's first byte gives, and every pattern read compiled and run over
//! texts the input holds too. Whatever the bytes: the reader reads or
//! refuses, never panics; a pattern it reads is compiled or refused as
//! larger than its bound, nothing else; a program's two runners -- the lazy automaton
//! and the Pike machine it hands over to -- end a search alike; the first
//! match known ends no later than the leftmost-first one; a search over a
//! stream cut anywhere decides what the whole search decides; no search
//! takes a step beyond its grant; a search that ends within its grant
//! took no more steps than the program's bound for the text's length, and
//! a search for the groups no more than their bound; and the groups of a
//! match end where the leftmost-first search says it ends.
//!
//! Checksums: none.

use atomos_patterns::{Error, Limits, Program, Searched, pcre};

/// The steps each search is granted.
const GRANT: u64 = 1 << 16;

/// Limits whose cache holds the fewest states, so that a run hands over
/// to the Pike machine.
const TINY: Limits = Limits {
    program: 1 << 18,
    cache: 0,
};

/// One run: the first byte the flags, then the pattern up to a zero
/// byte, then the text.
fn exercise(data: &[u8]) {
    let Some((&bits, rest)) = data.split_first() else {
        return;
    };
    let flags = pcre::Flags {
        caseless: bits & 1 != 0,
        dot_all: bits & 2 != 0,
        multiline: bits & 4 != 0,
        extended: bits & 8 != 0,
        ungreedy: bits & 16 != 0,
        dollar_end_only: bits & 32 != 0,
        anchored: bits & 64 != 0,
    };
    let (pattern, text) = match rest.iter().position(|&byte| byte == 0) {
        Some(at) => (&rest[..at], &rest[at + 1..]),
        None => (rest, &b""[..]),
    };
    let Ok(expression) = pcre::read(pattern, flags) else {
        return;
    };
    let limits = Limits {
        program: 1 << 18,
        ..Limits::default()
    };
    let (program, tiny) = match (
        Program::new(&expression, &limits),
        Program::new(&expression, &TINY),
    ) {
        (Ok(program), Ok(tiny)) => (program, tiny),
        (Err(Error::Larger { .. }), _) | (_, Err(Error::Larger { .. })) => return,
        (Err(error), _) | (_, Err(error)) => {
            panic!("{pattern:?} read but not compiled: {error}")
        }
    };
    let mut steps = GRANT;
    let leftmost = program.leftmost(&mut program.cache(), text, 0, &mut steps);
    let mut tiny_steps = GRANT;
    let handed = tiny.leftmost(&mut tiny.cache(), text, 0, &mut tiny_steps);
    if !matches!(leftmost, Searched::Unfinished(_)) && !matches!(handed, Searched::Unfinished(_)) {
        assert_eq!(leftmost, handed, "{pattern:?} on {text:?}");
    }
    for (searched, left, bound) in [
        (leftmost, steps, program.bound(text.len())),
        (handed, tiny_steps, tiny.bound(text.len())),
    ] {
        if !matches!(searched, Searched::Unfinished(_)) {
            assert!(
                GRANT - left <= bound,
                "{} steps past {bound}: {pattern:?}",
                GRANT - left
            );
        }
    }
    let mut steps = GRANT;
    let earliest = program.earliest(&mut program.cache(), text, 0, &mut steps);
    if let (Searched::Matched(first), Searched::Matched(end)) = (earliest, leftmost) {
        assert!(first <= end, "{first} after {end}");
    }
    // The cut is the text's last byte's, apart from the flags.
    let cut = text
        .last()
        .map_or(0, |&last| usize::from(last) % (text.len() + 1));
    let mut cache = program.cache();
    let mut stream = program.stream();
    let mut steps = GRANT;
    let decided = program
        .resume(&mut cache, &mut stream, &text[..cut], &mut steps)
        .or_else(|| program.resume(&mut cache, &mut stream, &text[cut..], &mut steps))
        .unwrap_or_else(|| program.finish(&mut cache, &mut stream, &mut steps));
    if !matches!(earliest, Searched::Unfinished(_)) && !matches!(decided, Searched::Unfinished(_)) {
        assert_eq!(decided, earliest, "{pattern:?} on {text:?} cut at {cut}");
    }
    let mut steps = GRANT;
    let groups = program.captures(text, 0, &mut steps);
    if groups.is_ok() {
        let bound = program.groups_bound(text.len());
        assert!(
            GRANT - steps <= bound,
            "{} steps past {bound}: groups of {pattern:?}",
            GRANT - steps
        );
    }
    match (groups, leftmost) {
        (Ok(Some(captures)), leftmost) => {
            let whole = captures.get(0).expect("group 0 of a match");
            assert!(whole.start <= whole.end && whole.end <= text.len());
            if !matches!(leftmost, Searched::Unfinished(_)) {
                assert_eq!(
                    leftmost,
                    Searched::Matched(whole.end),
                    "{pattern:?} on {text:?}"
                );
            }
        }
        (Ok(None), Searched::Matched(end)) => {
            panic!("{pattern:?} on {text:?}: no groups for the match ending at {end}")
        }
        _ => {}
    }
}

fn main() {
    atomos_fuzz::run(exercise);
}
