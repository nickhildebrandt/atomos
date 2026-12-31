// SPDX-License-Identifier: Apache-2.0

//! The cost campaign: for each pattern of a set in the shape of the Core
//! Rule Set's and ET Open's, the worst bytes found for it -- a text grown by
//! mutation towards the most steps per byte -- and what a step costs in
//! time there. A budget of inspection is built from the program's bound per
//! byte ([`Program::bound`]) and the time of a step; the bound is proved by
//! the property tests and the fuzz target, so the campaign's own figure is
//! the time of a step at its worst, which a budget's constant is taken
//! from, and how near hostile bytes come to the bound. The groups machine
//! ([`Program::captures`]) is measured the same way against its own bound
//! ([`Program::groups_bound`]), and over a pattern of a hundred groups on
//! its worst text, where every run copies every group. A measurement run by
//! hand: `cargo test -p atomos-patterns --test cost -- --ignored`.

mod common;

use std::time::Instant;

use atomos_patterns::{Limits, Program, Steps, pcre};

use common::Numbers;

/// The patterns of the campaign: counted repetitions as the Core Rule Set
/// writes them (`{1,255}`, `{1,100}`, `{0,16}`), lazy wildcards between
/// keywords, alternations that overlap, and the pattern whose deterministic
/// automaton has the most states for its size, which thrashes any cache.
const PATTERNS: [&[u8]; 8] = [
    br"(?:[\s\x0b]|/\*.*?\*/){1,255}select",
    br"union[\s\x0b]+(?:all[\s\x0b]+)?select.{1,100}?from",
    br"[a-z]{0,16}[0-9]{0,16}[a-z]{0,16}=",
    br"(?:a|b|ab|ba)*c",
    br"[^=&]{1,100}?=[^&]{1,100}?&",
    br"^GET\s+/[^\s]{1,255}\.php\?id=[0-9]+",
    br"(?s).*a.{20}",
    br"(?:\b(?:on\w+|style)\s*=|<\s*script\b)",
];

/// The length of a text of the campaign.
const LENGTH: usize = 4096;

/// How many mutations a pattern's text goes through.
const MUTATIONS: usize = 1500;

/// A count of the steps a search takes.
struct Counted(u64);

impl Steps for Counted {
    fn take(&mut self, count: u64) -> bool {
        self.0 += count;
        true
    }
}

/// How many mutations a pattern's text goes through for the groups
/// machine, which takes longer a text.
const GROUPS_MUTATIONS: usize = 300;

/// What is measured: a search for a match's end, or for its groups.
#[derive(Clone, Copy)]
enum Runner {
    /// [`Program::leftmost`].
    Leftmost,
    /// [`Program::captures`].
    Groups,
}

impl Runner {
    /// The steps a search of `text` takes.
    fn steps(self, program: &Program, text: &[u8]) -> u64 {
        let mut counted = Counted(0);
        self.search(program, text, &mut counted);
        counted.0
    }

    /// One search of `text`.
    fn search(self, program: &Program, text: &[u8], counted: &mut Counted) {
        match self {
            Self::Leftmost => {
                program.leftmost(&mut program.cache(), text, 0, counted);
            }
            Self::Groups => {
                // A count refuses no step, so the search ends decided.
                let _decided = program.captures(text, 0, counted);
            }
        }
    }

    /// The bound of a search over `length` bytes.
    fn bound(self, program: &Program, length: usize) -> u64 {
        match self {
            Self::Leftmost => program.bound(length),
            Self::Groups => program.groups_bound(length),
        }
    }
}

/// The bytes a text of `pattern` is grown from: the pattern's own, and the
/// separators the dialects' classes tell apart.
fn alphabet(pattern: &[u8]) -> Vec<u8> {
    let mut bytes: Vec<u8> = pattern
        .iter()
        .copied()
        .chain(*b" \t\x0b\n=&/*0aA")
        .collect();
    bytes.sort_unstable();
    bytes.dedup();
    bytes
}

/// The text with the most steps per byte that mutation finds for
/// `program`, and its steps.
fn worst(
    program: &Program,
    runner: Runner,
    pattern: &[u8],
    numbers: &mut Numbers,
) -> (Vec<u8>, u64) {
    let alphabet = alphabet(pattern);
    let mut text: Vec<u8> = (0..LENGTH)
        .map(|_| alphabet[numbers.index(alphabet.len())])
        .collect();
    let mut most = runner.steps(program, &text);
    let mutations = match runner {
        Runner::Leftmost => MUTATIONS,
        Runner::Groups => GROUPS_MUTATIONS,
    };
    for _ in 0..mutations {
        let mut changed = text.clone();
        let from = numbers.index(LENGTH);
        let span = 1 + numbers.index(64);
        if numbers.below(2) == 0 {
            for byte in changed.iter_mut().skip(from).take(span) {
                *byte = alphabet[numbers.index(alphabet.len())];
            }
        } else {
            let source = numbers.index(LENGTH);
            for offset in 0..span {
                if let (Some(&byte), true) = (text.get(source + offset), from + offset < LENGTH) {
                    changed[from + offset] = byte;
                }
            }
        }
        let steps = runner.steps(program, &changed);
        if steps >= most {
            most = steps;
            text = changed;
        }
    }
    (text, most)
}

/// The least time in nanoseconds of a search of `text`, of a few; a
/// leftmost search keeps its cache from one to the next.
fn nanoseconds(program: &Program, runner: Runner, text: &[u8]) -> f64 {
    let mut cache = program.cache();
    (0..15)
        .map(|_| {
            let started = Instant::now();
            match runner {
                Runner::Leftmost => {
                    program.leftmost(&mut cache, text, 0, &mut Counted(0));
                }
                Runner::Groups => runner.search(program, text, &mut Counted(0)),
            }
            started.elapsed().as_secs_f64() * 1e9
        })
        .fold(f64::INFINITY, f64::min)
}

/// One line of the campaign's table.
#[expect(
    clippy::cast_precision_loss,
    reason = "figures said to a person, to a tenth"
)]
fn line(pattern: &[u8], name: &str, bound: u64, steps: u64, time: f64, length: usize) -> String {
    let length = length as f64;
    format!(
        "{}\t{name}\t{:.1}\t{:.2}\t{:.2}\t{:.3}",
        String::from_utf8_lossy(pattern),
        bound as f64 / (length + 1.0),
        steps as f64 / length,
        time / length,
        time / steps as f64,
    )
}

/// Verifies: REQ-PATTERN-8. Technique: scenario. Oracle: invariant.
#[test]
#[ignore = "a measurement: run it with --ignored when the bound's constants are to be measured"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_worst_bytes_of_each_pattern_stay_within_its_bound_and_say_a_step_s_time() {
    let mut numbers = Numbers::new(0x2545_F491_4F6C_DD1D);
    let small = Limits {
        cache: 64 << 10,
        ..Limits::default()
    };
    eprintln!("pattern\tcache or runner\tbound/byte\tworst steps/byte\tns/byte\tns/step");
    for pattern in PATTERNS {
        let expression = pcre::read(pattern, pcre::Flags::default()).expect("a pattern read");
        for (name, limits, runner) in [
            ("default", Limits::default(), Runner::Leftmost),
            ("64 KiB", small, Runner::Leftmost),
            ("groups", Limits::default(), Runner::Groups),
        ] {
            let program = Program::new(&expression, &limits).expect("a program");
            let (text, steps) = worst(&program, runner, pattern, &mut numbers);
            let bound = runner.bound(&program, text.len());
            assert!(steps <= bound, "{steps} of {bound}");
            let time = nanoseconds(&program, runner, &text);
            eprintln!("{}", line(pattern, name, bound, steps, time, text.len()));
        }
    }
    // A hundred groups in one repeated alternation: on a text of the one
    // byte every alternative takes, each of the hundred runs copies all
    // 202 slots at every position.
    let pattern = format!("(?:{})*", ["(x)"; 100].join("|"));
    let expression = pcre::read(pattern.as_bytes(), pcre::Flags::default()).expect("read");
    let program = Program::new(&expression, &Limits::default()).expect("a program");
    let text = vec![b'x'; LENGTH];
    let steps = Runner::Groups.steps(&program, &text);
    let bound = program.groups_bound(text.len());
    assert!(steps <= bound, "{steps} of {bound}");
    let time = nanoseconds(&program, Runner::Groups, &text);
    eprintln!(
        "{}",
        line(
            b"(?:(x)|..100..)*",
            "groups",
            bound,
            steps,
            time,
            text.len()
        )
    );
}
