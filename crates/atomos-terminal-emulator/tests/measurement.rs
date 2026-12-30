// SPDX-License-Identifier: GPL-3.0-or-later

//! The emulator's throughput on the study rustterminal's corpus: 500,000
//! lines, about 77 MiB (the study's own is 81,155,268 bytes), of about 120
//! columns, a line's columns counted by its characters as the study's
//! `gen-corpus.py` counts them (`len`), half plain ASCII as a build log
//! writes, a third with SGR colours as `ls --color` and a compiler write,
//! the rest UTF-8 with accents, wide CJK characters and emoji; fed in
//! chunks of 8 KiB, as VTE reads its PTY. The study's own generator draws
//! from Python's random numbers; this one draws the same mixture from a
//! fixed sequence of its own, so that the corpus is the same on every
//! machine without Python. Run by hand, in release, on a quiet machine:
//!
//! `cargo test --release -p atomos-terminal-emulator --test measurement -- --ignored --nocapture`
//!
//! Beside the whole emulator, the parser alone -- the UTF-8 decoder and
//! the parser, as VTE's developers' program parser-cat times VTE's with
//! `--quiet --benchmark` -- is timed on the same corpus, which the test
//! leaves in the tests' scratch directory for parser-cat to read
//! (measurement 0511 compares them).

use std::fmt::Write as _;
use std::hint::black_box;
use std::path::Path;
use std::time::Instant;

use atomos_terminal_emulator::parser::{Kind, Parser};
use atomos_terminal_emulator::terminal::Terminal;
use atomos_terminal_emulator::utf8::Decoder;

/// The words of the plain and the coloured lines.
const WORDS: [&str; 16] = [
    "compiling",
    "atomos",
    "terminal",
    "grid",
    "scrollback",
    "warning:",
    "error[E0599]",
    "src/main.rs:42:7",
    "Finished",
    "release",
    "target",
    "0x7ffd3a",
    "-->",
    "|",
    "=",
    "note:",
];

/// The words beyond ASCII of the last kind of line: accents, Greek,
/// Cyrillic, wide CJK, emoji, and a combining accent.
const UTF8: [&str; 11] = [
    "Gr\u{fc}\u{df}e",
    "na\u{ef}ve",
    "fa\u{e7}ade",
    "\u{65e5}\u{672c}\u{8a9e}",
    "\u{7aef}\u{672b}",
    "\u{6f22}\u{5b57}\u{30c6}\u{30b9}\u{30c8}",
    "\u{1f642}",
    "\u{1f680}",
    "\u{395}\u{3bb}\u{3bb}\u{3b7}\u{3bd}\u{3b9}\u{3ba}\u{3ac}",
    "\u{43a}\u{438}\u{440}\u{438}\u{43b}\u{43b}\u{438}\u{446}\u{430}",
    "e\u{301}",
];

/// The SGR colours and renditions of the coloured lines.
const COLOURS: [u8; 12] = [31, 32, 33, 34, 35, 36, 1, 4, 91, 92, 93, 94];

/// The corpus's lines: about 77 MiB.
const LINES: usize = 500_000;

/// The size of a chunk fed at once.
const CHUNK: usize = 8 * 1024;

/// A fixed sequence of numbers (xorshift64*), the same on every machine.
struct Draws(u64);

impl Draws {
    /// The next number below `bound`.
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let drawn = self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33;
        usize::try_from(drawn).unwrap() % bound
    }
}

/// The corpus of `lines` lines: the study's mixture of lines, and at the
/// end the title set to DONE, the mark the study's harnesses waited for.
fn corpus(lines: usize) -> Vec<u8> {
    let mut draws = Draws(20_261_224);
    let mut text = String::new();
    for line in 0..lines {
        let kind = line % 6;
        let mut width = 0;
        let mut first = true;
        while width < 110 {
            if !first {
                text.push(' ');
            }
            first = false;
            let word = if kind < 3 {
                let word = WORDS[draws.below(WORDS.len())];
                text.push_str(word);
                word.chars().count()
            } else if kind < 5 {
                let word = WORDS[draws.below(WORDS.len())];
                let colour = COLOURS[draws.below(COLOURS.len())];
                write!(text, "\x1b[{colour}m{word}\x1b[0m").unwrap();
                word.chars().count()
            } else {
                let at = draws.below(UTF8.len() + WORDS.len());
                let word = UTF8
                    .get(at)
                    .copied()
                    .unwrap_or_else(|| WORDS[at - UTF8.len()]);
                text.push_str(word);
                word.chars().count()
            };
            width += word + 1;
        }
        text.push_str("\r\n");
    }
    text.push_str("\x1b]0;DONE\x07");
    text.into_bytes()
}

/// Verifies: REQ-TERMINAL-7. Technique: measurement. Oracle: the
/// requirement's bound, 120 MiB/s, which measurement 0505 holds the
/// printed rates to; the title DONE shows every byte was taken.
#[test]
#[ignore = "a measurement: run it with --ignored when the parser, the handlers or the screen change"]
fn the_study_corpus_is_timed() {
    let corpus = corpus(LINES);
    let mebibytes = f64::from(u32::try_from(corpus.len()).unwrap()) / f64::from(1_u32 << 20);
    let mut rates = Vec::new();
    for _ in 0..5 {
        let mut terminal = Terminal::new(120, 40, 10_000);
        let started = Instant::now();
        for chunk in corpus.chunks(CHUNK) {
            terminal.feed(black_box(chunk));
        }
        let seconds = started.elapsed().as_secs_f64();
        assert_eq!(terminal.window_title(), "DONE");
        black_box(terminal.take_damage());
        rates.push(mebibytes / seconds);
    }
    rates.sort_by(f64::total_cmp);
    println!(
        "| {mebibytes:.1} MiB | median {:.0} MiB/s | least {:.0} MiB/s | most {:.0} MiB/s |",
        rates[2], rates[0], rates[4]
    );
}

/// The name the corpus is left under in the tests' scratch directory, for
/// VTE's parser-cat to read.
const LEFT: &str = "study-corpus.bin";

/// How many sequences VTE 0.80.1's parser completes of the corpus, as
/// `parser-cat --quiet --statistics` counts them (measurement 0511):
/// 56,647,580 graphic characters, 1,000,000 controls, 4,765,408 control
/// sequences and one OSC.
const VTE_S_SEQUENCES: u64 = 62_412_989;

/// Verifies: REQ-TERMINAL-9. Technique: measurement. Oracle: VTE 0.80.1's
/// parser-cat timing VTE's parser on the corpus the test leaves in the
/// tests' scratch directory (`target/tmp/study-corpus.bin`), which
/// measurement 0511 sets beside the printed rates; and, so that a rate is
/// never one of a parser that reads the corpus otherwise, the count of
/// sequences VTE's parser completes of it, which every round's count is.
/// The corpus ends, as the study's generator ends it, with the OSC that
/// sets the title to `DONE`: the last sequence completed is that OSC
/// whatever the chunks, so the parser read the corpus to its last byte.
#[test]
#[ignore = "a measurement: run it with --ignored when the parser or the UTF-8 decoder change"]
fn the_parser_alone_is_timed_on_the_study_corpus() {
    let corpus = corpus(LINES);
    std::fs::write(Path::new(env!("CARGO_TARGET_TMPDIR")).join(LEFT), &corpus).unwrap();
    let mebibytes = f64::from(u32::try_from(corpus.len()).unwrap()) / f64::from(1_u32 << 20);
    let mut rates = Vec::new();
    let mut counted = Vec::new();
    for _ in 0..5 {
        let mut decoder = Decoder::new();
        let mut parser = Parser::new();
        let mut sequences = 0_u64;
        let started = Instant::now();
        for chunk in corpus.chunks(CHUNK) {
            decoder.decode_into(black_box(chunk), &mut |character| {
                if parser.feed(character) != Kind::None {
                    sequences += 1;
                    black_box(parser.sequence());
                }
            });
        }
        let seconds = started.elapsed().as_secs_f64();
        assert_eq!(parser.sequence().kind(), Kind::Osc);
        counted.push(sequences);
        rates.push(mebibytes / seconds);
    }
    assert!(
        counted.iter().all(|&count| count == VTE_S_SEQUENCES),
        "{counted:?}"
    );
    rates.sort_by(f64::total_cmp);
    println!(
        "| parser alone | {mebibytes:.1} MiB | {} sequences | median {:.0} MiB/s | least {:.0} MiB/s | most {:.0} MiB/s |",
        counted[0], rates[2], rates[0], rates[4]
    );
}

/// Verifies: REQ-TERMINAL-7. Technique: specification. Oracle: the study's
/// `gen-corpus.py`, which adds words while the characters of a line's
/// words and spaces (Python's `len`) are fewer than 110: each line, its
/// colours left out, holds 109 characters at least, and fewer than 109
/// without its last word -- the UTF-8 lines too, whose bytes outnumber
/// their characters (review of termemulator1, finding 4).
#[test]
fn a_line_holds_the_study_s_columns_counted_by_characters() {
    let corpus = String::from_utf8(corpus(600)).unwrap();
    let mut lines = 0;
    for line in corpus.split("\r\n").take(600) {
        let mut plain = String::new();
        let mut rest = line;
        while let Some((before, after)) = rest.split_once('\x1b') {
            plain.push_str(before);
            rest = after.split_once('m').unwrap().1;
        }
        plain.push_str(rest);
        let columns = plain.chars().count();
        let last = plain.rsplit(' ').next().unwrap().chars().count();
        assert!(columns >= 109, "{columns} columns: {plain}");
        assert!(columns - last - 1 < 109, "{columns} columns: {plain}");
        lines += 1;
    }
    assert_eq!(lines, 600);
}
