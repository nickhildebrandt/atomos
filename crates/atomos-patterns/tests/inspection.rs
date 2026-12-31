// SPDX-License-Identifier: Apache-2.0

//! The matcher as an inspector uses it, through its public surface alone:
//! a literal set as the prefilter of rules, each candidate confirmed by its
//! rule's PCRE pattern, over a request whole and over its segments; and the
//! literal set's speed over a set of the shape of ET Open's fast patterns,
//! a measurement run by hand.

mod common;

use std::ops::ControlFlow;
use std::time::Instant;

use atomos_patterns::{Case, Limits, Literal, Literals, Program, Searched, Seen, pcre};

use common::Numbers;

/// A rule of the scenario: its fast pattern and the pattern that confirms
/// it.
struct Rule {
    /// The fast pattern, and its case.
    fast: (&'static [u8], Case),
    /// The confirming PCRE pattern and its flags.
    confirm: (&'static [u8], pcre::Flags),
}

/// The scenario's rules.
fn rules() -> Vec<Rule> {
    let caseless = pcre::Flags {
        caseless: true,
        ..pcre::Flags::default()
    };
    vec![
        Rule {
            fast: (b"/wp-login.php", Case::AsciiInsensitive),
            confirm: (br"^POST\s+/wp-login\.php", caseless),
        },
        Rule {
            fast: (b"User-Agent: Mozilla/4.0", Case::Sensitive),
            confirm: (
                br"User-Agent: Mozilla/4\.0 \(compatible; MSIE [5-6]\.0;",
                pcre::Flags::default(),
            ),
        },
        Rule {
            fast: (b"cmd.exe", Case::AsciiInsensitive),
            confirm: (br"cmd\.exe\s+/c\s", caseless),
        },
    ]
}

/// The rules a request raises: each whose fast pattern occurs and whose
/// pattern then matches.
fn raised(rules: &[Rule], set: &Literals, programs: &[Program], request: &[u8]) -> Vec<usize> {
    let mut seen = Seen::new();
    set.occurring(request, &mut seen);
    let mut raised: Vec<usize> = seen
        .found()
        .iter()
        .copied()
        .filter(|&rule| {
            let program = &programs[rule];
            let mut steps = 100_000_u64;
            matches!(
                program.leftmost(&mut program.cache(), request, 0, &mut steps),
                Searched::Matched(_)
            )
        })
        .collect();
    raised.sort_unstable();
    assert!(raised.iter().all(|&rule| rule < rules.len()));
    raised
}

/// Verifies: REQ-PATTERN-1, REQ-PATTERN-2, REQ-PATTERN-3. Technique: scenario. Oracle: specification.
#[test]
fn a_prefilter_s_candidates_are_confirmed_by_their_rules_patterns() {
    let rules = rules();
    let set = Literals::new(rules.iter().map(|rule| Literal {
        bytes: rule.fast.0,
        case: rule.fast.1,
    }))
    .expect("a set");
    let programs: Vec<Program> = rules
        .iter()
        .map(|rule| {
            let expression = pcre::read(rule.confirm.0, rule.confirm.1).expect("a rule's pattern");
            Program::new(&expression, &Limits::default()).expect("a program")
        })
        .collect();
    let attack = b"POST /WP-LOGIN.PHP HTTP/1.1\r\nUser-Agent: Mozilla/4.0 (compatible; MSIE 6.0; Windows)\r\n\r\nx=cmd.exe /c dir";
    assert_eq!(raised(&rules, &set, &programs, attack), [0, 1, 2]);
    let near = b"GET /wp-login.php HTTP/1.1\r\nUser-Agent: mozilla/4.0 (compatible; MSIE 7.0)\r\n\r\ncmd.exe";
    assert_eq!(raised(&rules, &set, &programs, near), Vec::<usize>::new());
    let mut scan = set.scan();
    let mut found = Vec::new();
    for segment in attack.chunks(5) {
        let _ = set.resume(&mut scan, segment, |occurrence| {
            found.push(occurrence.literal);
            ControlFlow::Continue(())
        });
    }
    assert_eq!(found, [0, 1, 2]);
    let program = &programs[2];
    let mut cache = program.cache();
    let mut stream = program.stream();
    let mut decided = None;
    for segment in attack.chunks(3) {
        let mut steps = 10_000_u64;
        decided = program.resume(&mut cache, &mut stream, segment, &mut steps);
        if decided.is_some() {
            break;
        }
    }
    assert_eq!(decided, Some(Searched::Matched(attack.len() - 3)));
}

/// Bytes as a text of the web holds them: words, paths and headers' signs.
const TEXT: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/.-_=?&:; %\"'<>";

/// `count` literals of the shape strand B counted in ET Open's fast patterns
/// (`ownids-strands/B-census/tables.md`): 1.2 % of one to three bytes, 9.4 %
/// of four to seven, 42.5 % of eight to fifteen, 47 % of sixteen to forty,
/// 48 % insensitive to case; nine in ten made of the web's bytes, one in ten
/// of any byte.
fn shaped(count: usize, numbers: &mut Numbers) -> Vec<(Vec<u8>, Case)> {
    (0..count)
        .map(|_| {
            let share = numbers.below(1000);
            let length = match share {
                0..12 => 1 + numbers.below(3),
                12..106 => 4 + numbers.below(4),
                106..531 => 8 + numbers.below(8),
                _ => 16 + numbers.below(25),
            };
            let binary = numbers.below(10) == 0;
            let bytes: Vec<u8> = (0..length)
                .map(|_| {
                    if binary {
                        u8::try_from(numbers.below(256)).unwrap_or(0)
                    } else {
                        TEXT[numbers.index(TEXT.len())]
                    }
                })
                .collect();
            let case = if numbers.below(100) < 48 {
                Case::AsciiInsensitive
            } else {
                Case::Sensitive
            };
            (bytes, case)
        })
        .collect()
}

/// A corpus of `bytes` bytes: the web's bytes in runs, with now and then a
/// literal of the set in it and stretches of any byte.
fn corpus(bytes: usize, literals: &[(Vec<u8>, Case)], numbers: &mut Numbers) -> Vec<u8> {
    let mut corpus = Vec::with_capacity(bytes + 64);
    while corpus.len() < bytes {
        match numbers.below(100) {
            0 => {
                let (literal, _) = &literals[numbers.index(literals.len())];
                corpus.extend_from_slice(literal);
            }
            1..10 => corpus.extend((0..64).map(|_| u8::try_from(numbers.below(256)).unwrap_or(0))),
            _ => corpus.extend((0..32).map(|_| TEXT[numbers.index(TEXT.len())])),
        }
    }
    corpus
}

/// Verifies: REQ-PATTERN-7. Technique: scenario. Oracle: specification.
#[test]
#[ignore = "a measurement: run it with --ignored when the literal set's speed is to be measured"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_literal_set_s_speed_over_sets_of_et_open_s_shape() {
    let mut numbers = Numbers::new(0x9E37_79B9_7F4A_7C15);
    for count in [500, 3_653, 43_056] {
        let literals = shaped(count, &mut numbers);
        let started = Instant::now();
        let set = Literals::new(
            literals
                .iter()
                .map(|(bytes, case)| Literal { bytes, case: *case }),
        )
        .expect("a set");
        let built = started.elapsed();
        let text = corpus(64 << 20, &literals, &mut numbers);
        let mut seen = Seen::new();
        let mut found = 0_usize;
        let started = Instant::now();
        for buffer in text.chunks(1460) {
            set.occurring(buffer, &mut seen);
            found += seen.found().len();
        }
        let scanned = started.elapsed();
        eprintln!(
            "literals {count}: built in {built:?}, {} bytes; 64 MiB in 1460-byte buffers in {scanned:?}, {:.0} MB/s, {found} found",
            set.memory(),
            64.0 * 1.048_576 / scanned.as_secs_f64()
        );
    }
}
