// SPDX-License-Identifier: Apache-2.0

//! The scanner against glibc's own `getopt_long`, through util-linux's
//! `getopt(1)`, which runs it over the option string and the long options
//! it is given and prints what it returned: a million generated tables and
//! command lines, each read by both, every difference a finding
//! (decision 0071's oracles; CONTRIBUTING §7a, every implementation of an
//! established format has its differential test).
//!
//! `getopt(1)` gives each long name a value of its own, which is all the
//! model produces: a flag has one long name. It prints each option as
//! glibc returned it -- a letter as `-x`, a long option by its whole name,
//! its argument quoted for the shell, `''` for an optional one not given
//! -- then `--` and the operands; and it writes glibc's diagnostic for
//! each refusal to standard error, as `PROGRAM: ...` with the name `-n`
//! gives it, going on after one. The scanner stops at its first refusal,
//! so where glibc refused, its first diagnostic is the scanner's refusal
//! and what it printed begins with the options the scanner read before
//! it.

mod common;

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use atomos_arguments::{Item, Letter, Named, Order, Refused, Switch, Takes, scan};

use common::quoted;

/// How many cases the differential reads.
const CASES: usize = 1_000_000;

/// The letters a table declares from: every letter getopt can take, a
/// digit among them.
const LETTERS: &[u8] = b"abcdxyzAB09W";

/// The long names a table declares from, chosen to begin one another.
const NAMES: &[&str] = &[
    "all", "alpha", "alp", "take", "tall", "talk", "t", "verbose", "verbatim", "x-y", "color",
    "colour", "a",
];

/// The pieces a command line is made of, beside the generated ones.
const PIECES: &[&[u8]] = &[
    b"--",
    b"-",
    b"---",
    b"--=x",
    b"--=",
    b"operand",
    b"-\xc3\xa9",
    b"--a=b=c",
    b"--all=",
    b"x y",
    b"it's",
    b"",
    b"-:",
    b"-?",
    b"-W",
];

/// A small deterministic generator, splitmix64: a case is its index.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap_or(1)).unwrap_or(0)
    }

    fn takes(&mut self) -> Takes {
        [Takes::Nothing, Takes::Required, Takes::Optional][self.below(3)]
    }
}

/// One case: a table, an order, and the words.
struct Case {
    table: Vec<Switch<usize>>,
    order: Order,
    posixly_correct: bool,
    words: Vec<OsString>,
}

fn case(index: usize) -> Case {
    let mut draw = Draw(u64::try_from(index).unwrap_or(0));
    let mut table = Vec::new();
    let mut letters: Vec<u8> = LETTERS.to_vec();
    for _ in 0..draw.below(5) {
        let letter = letters.remove(draw.below(letters.len()));
        let takes = draw.takes();
        table.push(Switch {
            short: Some(Letter::new(letter)),
            long: None,
            takes,
            key: table.len(),
        });
    }
    let mut names: Vec<&'static str> = NAMES.to_vec();
    for _ in 0..draw.below(6) {
        let name = names.remove(draw.below(names.len()));
        let takes = draw.takes();
        table.push(Switch {
            short: None,
            long: Some(name),
            takes,
            key: table.len(),
        });
    }
    let order = if draw.below(4) == 0 {
        Order::RequireOrder
    } else {
        Order::Permute
    };
    let posixly_correct = draw.below(8) == 0;
    let mut words = Vec::new();
    for _ in 0..draw.below(7) {
        let word: Vec<u8> = match draw.below(6) {
            0 => PIECES[draw.below(PIECES.len())].to_vec(),
            1 | 2 => {
                let mut word = b"-".to_vec();
                for _ in 0..=draw.below(3) {
                    word.push(LETTERS[draw.below(LETTERS.len())]);
                }
                word
            }
            3 | 4 => {
                let name = NAMES[draw.below(NAMES.len())];
                let cut = 1 + draw.below(name.len());
                let mut word = b"--".to_vec();
                word.extend_from_slice(&name.as_bytes()[..cut]);
                if draw.below(3) == 0 {
                    word.extend_from_slice(b"=v");
                }
                word
            }
            _ => format!("w{}", draw.below(10)).into_bytes(),
        };
        words.push(OsStr::from_bytes(&word).to_os_string());
    }
    Case {
        table,
        order,
        posixly_correct,
        words,
    }
}

/// What `getopt(1)` prints and its first diagnostic, as the scanner
/// reads the case: the options it read, then -- where it refused nothing
/// -- `--` and the operands.
fn expected(case: &Case) -> (Vec<u8>, Option<Vec<u8>>) {
    let read: Vec<Result<Item<usize>, Refused>> = atomos_arguments::Scanner::new(
        &case.table,
        &case.words,
        case.order.under(case.posixly_correct),
    )
    .collect();
    let mut printed = Vec::new();
    let mut operands = Vec::new();
    let mut refusal = None;
    for item in read {
        match item {
            Ok(Item::Option {
                key,
                argument,
                named,
            }) => {
                match named {
                    Named::Short(letter) => {
                        printed.extend_from_slice(b" -");
                        printed.push(letter);
                    }
                    Named::Whole(name) | Named::Prefix(name) => {
                        printed.extend_from_slice(b" --");
                        printed.extend_from_slice(name.as_bytes());
                    }
                }
                if case.table[key].takes != Takes::Nothing {
                    printed.push(b' ');
                    printed.extend_from_slice(&quoted(
                        argument.as_deref().map_or(b"", OsStr::as_bytes),
                    ));
                }
            }
            Ok(Item::Operand(word)) => operands.push(word),
            Err(refused) => refusal = Some(refused.line(OsStr::new("prog"))),
        }
    }
    if refusal.is_none() {
        printed.extend_from_slice(b" --");
        for operand in operands {
            printed.push(b' ');
            printed.extend_from_slice(&quoted(operand.as_bytes()));
        }
        printed.push(b'\n');
    }
    (printed, refusal)
}

/// What glibc says of the case, through `getopt(1)`.
fn asked(case: &Case) -> (Vec<u8>, Vec<u8>, bool) {
    let mut letters = String::new();
    if case.order == Order::RequireOrder {
        letters.push('+');
    }
    let mut longs = Vec::new();
    for switch in &case.table {
        let colons = match switch.takes {
            Takes::Nothing => "",
            Takes::Required => ":",
            Takes::Optional => "::",
        };
        match (switch.short, switch.long) {
            (Some(letter), _) => {
                letters.push(char::from(letter));
                letters.push_str(colons);
            }
            (None, Some(name)) => longs.push(format!("{name}{colons}")),
            (None, None) => {}
        }
    }
    let mut command = atomos_testkit::run::cleared("/usr/bin/getopt");
    command
        .env("LC_ALL", "C")
        .args(["-n", "prog", "-o", &letters]);
    if !longs.is_empty() {
        command.arg("-l").arg(longs.join(","));
    }
    if case.posixly_correct {
        command.env("POSIXLY_CORRECT", "1");
    }
    let output = command
        .arg("--")
        .args(&case.words)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "getopt(1) cannot be started: {}",
                atomos_error::said(&error)
            )
        });
    (output.stdout, output.stderr, output.status.success())
}

/// Verifies: REQ-ARG-1, REQ-ARG-2. Technique: differential, over a million
/// generated tables and command lines. Oracle: reference (glibc 2.41's
/// `getopt_long`, through util-linux's `getopt(1)`).
#[test]
#[ignore = "an oracle: needs getopt, and the mechanism stage runs it"]
fn the_scanner_reads_every_command_line_as_glibc_s_getopt_long_reads_it() {
    let next = AtomicUsize::new(0);
    let differences = Mutex::new(Vec::new());
    let threads = std::thread::available_parallelism().map_or(4, |count| count.get().min(64));
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                loop {
                    // Ordering: Relaxed -- a counter that hands out distinct case indices; the
                    // read-modify-write alone makes them unique, the differences go through
                    // their mutex, and the scope's join orders them before they are read.
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    if index >= CASES {
                        break;
                    }
                    let case = case(index);
                    let (printed, refusal) = expected(&case);
                    let (stdout, stderr, success) = asked(&case);
                    let same = match &refusal {
                        None => success && stderr.is_empty() && stdout == printed,
                        Some(line) => {
                            !success && stderr.starts_with(line) && stdout.starts_with(&printed)
                        }
                    };
                    if !same {
                        let mut found = differences.lock().unwrap_or_else(PoisonError::into_inner);
                        if found.len() < 10 {
                            found.push(format!(
                                "case {index}: table {:?}, {:?}, POSIXLY_CORRECT {}, words {:?}\n  \
                                 glibc: {:?} {:?}\n  scanner: {:?} {:?}",
                                case.table,
                                case.order,
                                case.posixly_correct,
                                case.words,
                                String::from_utf8_lossy(&stdout),
                                String::from_utf8_lossy(&stderr),
                                String::from_utf8_lossy(&printed),
                                refusal.as_deref().map(String::from_utf8_lossy),
                            ));
                        }
                    }
                }
            });
        }
    });
    let found = differences
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    assert!(
        found.is_empty(),
        "the scanner departs from glibc:\n{}",
        found.join("\n")
    );
}

/// Verifies: REQ-ARG-1. Technique: partition (the generator's reach).
/// Oracle: invariant -- the cases the differential reads reach every
/// kind of item and every refusal glibc has, so that its million are no
/// million of one kind.
#[test]
fn the_generated_cases_reach_every_item_and_every_refusal() {
    let mut reached = [false; 8];
    for index in 0..20_000 {
        let case = case(index);
        for item in scan(&case.table, &case.words, case.order)
            .into_iter()
            .flatten()
        {
            match item {
                Item::Option {
                    named: Named::Short(_),
                    ..
                } => reached[0] = true,
                Item::Option {
                    named: Named::Prefix(_),
                    ..
                } => reached[1] = true,
                Item::Option { .. } | Item::Operand(_) => {}
            }
        }
        if let Err(refused) = scan(&case.table, &case.words, case.order) {
            let at = match refused {
                Refused::InvalidShort(_) => 2,
                Refused::ShortArgumentMissing(_) => 3,
                Refused::Unrecognised(_) => 4,
                Refused::Ambiguous { .. } => 5,
                Refused::LongArgumentMissing(_) => 6,
                Refused::LongArgumentUnexpected(_) => 7,
            };
            reached[at] = true;
        }
    }
    assert_eq!(reached, [true; 8]);
}
