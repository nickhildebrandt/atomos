// SPDX-License-Identifier: MIT OR Apache-2.0

//! The scanner against glibc's own `getopt_long`: a million generated
//! tables and command lines, each read by both, every difference a finding
//! (decision 0071's oracles; CONTRIBUTING §7a, every implementation of an
//! established format has its differential test).
//!
//! glibc is asked by a small program of the test's own,
//! `fixtures/getopt/getopt_long.c`, compiled by the oracles' clang-19 and started
//! once for each thread of the test: it reads case after case from its
//! standard input and writes back what `getopt_long` said of each -- each
//! option it returned and its `optarg`, then the operands as it left them,
//! or the error it returned and `optopt` where it refused. Each long name
//! is given a value of its own, which is all the model produces: a flag
//! has one long name. The option string begins with `:` -- `+:` in the
//! order that stops at the first operand -- so that a missing argument is
//! told from the other refusals by what `getopt_long` returns; it writes
//! no diagnostic (`opterr` 0). The scanner stops at its first refusal, and
//! so is the program's case read no further after its first error.
//!
//! Two refusals glibc returns alike, `?` with `optopt` 0: a long name no
//! switch's begins with, and a prefix of switches that differ; and the
//! names it lists of the second are in its diagnostic alone. These, and
//! every diagnostic's words, are held by util-linux's `getopt(1)`, which
//! runs `getopt_long` too and writes glibc's diagnostic for each refusal,
//! over a few hundred of the cases: the scanner's reading and the
//! program's answer each against what it printed.

mod common;

use std::ffi::{OsStr, OsString};
use std::io::{BufReader, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use atomos_arguments::{Item, Letter, Named, Order, Refused, Switch, Takes, scan};
use atomos_syscall_process::random::Seeded;

use common::quoted;

/// How many cases the differential reads.
const CASES: usize = 1_000_000;

/// How many of them `getopt(1)` reads too, one in each
/// `CASES / PROGRAM_CASES`: a program started for each, the words of its
/// diagnostics held, and the program of the test held to it.
const PROGRAM_CASES: usize = 400;

/// The program of the test's own that asks glibc.
const HELPER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/getopt/getopt_long.c"
);

/// The compiler of the oracles, which compiles it.
const COMPILER: &str = "/usr/bin/clang-19";

/// The value `getopt_long` returns for the long option of the switch at
/// `key`: above every letter.
const LONG: u32 = 256;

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

/// A number below `bound`, which is not nought, drawn from `draw`.
fn below(draw: &mut Seeded, bound: usize) -> usize {
    let most = u64::try_from(bound - 1).unwrap_or(u64::MAX);
    usize::try_from(draw.up_to(most)).unwrap_or(0)
}

/// What a switch takes, drawn from `draw`.
fn takes_drawn(draw: &mut Seeded) -> Takes {
    [Takes::Nothing, Takes::Required, Takes::Optional][below(draw, 3)]
}

/// One case: a table, an order, and the words.
struct Case {
    table: Vec<Switch<usize>>,
    order: Order,
    posixly_correct: bool,
    words: Vec<OsString>,
}

/// The case of `index`: drawn from the workspace's seeded stream that the
/// index begins, so that a case is its index.
fn case(index: usize) -> Case {
    let mut draw = Seeded::new(u64::try_from(index).unwrap_or(0));
    let mut table = Vec::new();
    let mut letters: Vec<u8> = LETTERS.to_vec();
    for _ in 0..below(&mut draw, 5) {
        let letter = letters.remove(below(&mut draw, letters.len()));
        let takes = takes_drawn(&mut draw);
        table.push(Switch {
            short: Some(Letter::new(letter)),
            long: None,
            takes,
            key: table.len(),
        });
    }
    let mut names: Vec<&'static str> = NAMES.to_vec();
    for _ in 0..below(&mut draw, 6) {
        let name = names.remove(below(&mut draw, names.len()));
        let takes = takes_drawn(&mut draw);
        table.push(Switch {
            short: None,
            long: Some(name),
            takes,
            key: table.len(),
        });
    }
    let order = if below(&mut draw, 4) == 0 {
        Order::RequireOrder
    } else {
        Order::Permute
    };
    let posixly_correct = below(&mut draw, 8) == 0;
    let mut words = Vec::new();
    for _ in 0..below(&mut draw, 7) {
        let word: Vec<u8> = match below(&mut draw, 6) {
            0 => PIECES[below(&mut draw, PIECES.len())].to_vec(),
            1 | 2 => {
                let mut word = b"-".to_vec();
                for _ in 0..=below(&mut draw, 3) {
                    word.push(LETTERS[below(&mut draw, LETTERS.len())]);
                }
                word
            }
            3 | 4 => {
                let name = NAMES[below(&mut draw, NAMES.len())];
                let cut = 1 + below(&mut draw, name.len());
                let mut word = b"--".to_vec();
                word.extend_from_slice(&name.as_bytes()[..cut]);
                if below(&mut draw, 3) == 0 {
                    word.extend_from_slice(b"=v");
                }
                word
            }
            _ => format!("w{}", below(&mut draw, 10)).into_bytes(),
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
fn printed_by_getopt(case: &Case) -> Printed {
    let mut letters = String::new();
    if case.order == Order::RequireOrder {
        letters.push('+');
    }
    let mut longs = Vec::new();
    for switch in &case.table {
        match (switch.short, switch.long) {
            (Some(letter), _) => {
                letters.push(char::from(letter));
                letters.push_str(colons(switch.takes));
            }
            (None, Some(name)) => longs.push(format!("{name}{}", colons(switch.takes))),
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
    Printed {
        stdout: output.stdout,
        stderr: output.stderr,
        success: output.status.success(),
    }
}

/// What `getopt(1)` printed of a case.
struct Printed {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    success: bool,
}

impl Printed {
    /// Whether it printed `options` and, where `refusal` is none, nothing
    /// else and no diagnostic; or, where there is one, `options` first and
    /// the refusal as its first diagnostic.
    fn agrees(&self, options: &[u8], refusal: Option<&[u8]>) -> bool {
        match refusal {
            None => self.success && self.stderr.is_empty() && self.stdout == options,
            Some(line) => {
                !self.success && self.stderr.starts_with(line) && self.stdout.starts_with(options)
            }
        }
    }
}

/// The colons that follow a switch's name for what it takes.
fn colons(takes: Takes) -> &'static str {
    match takes {
        Takes::Nothing => "",
        Takes::Required => ":",
        Takes::Optional => "::",
    }
}

/// A part of what `getopt_long` said of a case.
#[derive(Debug, PartialEq, Eq)]
enum Said {
    /// It returned an option -- its letter, or [`LONG`] and the switch's
    /// key -- and `optarg`.
    Option(u32, Option<Vec<u8>>),
    /// It returned -1, these words left from `optind` on.
    Left(Vec<Vec<u8>>),
    /// It returned `?` or `:`, and `optopt`.
    Refused(u32, u32),
}

/// What glibc's `getopt_long` should say of the case, as the scanner reads
/// it.
fn said_by_the_scanner(case: &Case) -> Vec<Said> {
    let mut said = Vec::new();
    let mut operands = Vec::new();
    for item in atomos_arguments::Scanner::new(
        &case.table,
        &case.words,
        case.order.under(case.posixly_correct),
    ) {
        match item {
            Ok(Item::Option {
                key,
                argument,
                named,
            }) => said.push(Said::Option(
                match named {
                    Named::Short(letter) => u32::from(letter),
                    Named::Whole(_) | Named::Prefix(_) => long(key),
                },
                argument.map(OsString::into_vec),
            )),
            Ok(Item::Operand(word)) => operands.push(word.into_vec()),
            Err(refused) => {
                let of = |name: &str| {
                    long(
                        case.table
                            .iter()
                            .position(|switch| switch.long == Some(name))
                            .unwrap_or(usize::MAX),
                    )
                };
                said.push(match refused {
                    Refused::InvalidShort(letter) => Said::Refused(u32::from(b'?'), letter.into()),
                    Refused::ShortArgumentMissing(letter) => {
                        Said::Refused(u32::from(b':'), letter.into())
                    }
                    Refused::Unrecognised(_) | Refused::Ambiguous { .. } => {
                        Said::Refused(u32::from(b'?'), 0)
                    }
                    Refused::LongArgumentMissing(name) => Said::Refused(u32::from(b':'), of(name)),
                    Refused::LongArgumentUnexpected(name) => {
                        Said::Refused(u32::from(b'?'), of(name))
                    }
                });
                return said;
            }
        }
    }
    said.push(Said::Left(operands));
    said
}

/// The value `getopt_long` returns for the long option of the switch at
/// `key`.
fn long(key: usize) -> u32 {
    LONG + u32::try_from(key).unwrap_or(u32::MAX - LONG)
}

/// What `getopt(1)` prints of what `getopt_long` said: each option as
/// [`expected`] prints the scanner's, then `--` and the operands, unless it
/// refused one -- and whether it did.
fn printed_of(case: &Case, said: &[Said]) -> (Vec<u8>, bool) {
    let mut printed = Vec::new();
    for part in said {
        match part {
            Said::Option(returned, argument) => {
                let switch = case.table.iter().find(|switch| match switch.short {
                    Some(letter) => u32::from(letter.byte()) == *returned,
                    None => long(switch.key) == *returned,
                });
                if let Some(name) = switch.and_then(|switch| switch.long) {
                    printed.extend_from_slice(b" --");
                    printed.extend_from_slice(name.as_bytes());
                } else {
                    printed.extend_from_slice(b" -");
                    printed.push(u8::try_from(*returned).unwrap_or(b'?'));
                }
                if switch.is_some_and(|switch| switch.takes != Takes::Nothing) {
                    printed.push(b' ');
                    printed.extend_from_slice(&quoted(argument.as_deref().unwrap_or_default()));
                }
            }
            Said::Left(operands) => {
                printed.extend_from_slice(b" --");
                for operand in operands {
                    printed.push(b' ');
                    printed.extend_from_slice(&quoted(operand));
                }
                printed.push(b'\n');
            }
            Said::Refused(..) => return (printed, true),
        }
    }
    (printed, false)
}

/// The test's program, compiled into `directory`.
fn compiled(directory: &Path) -> PathBuf {
    let program = directory.join("getopt_long");
    let output = atomos_testkit::run::cleared(COMPILER)
        // Where the compiler finds the linker it runs.
        .env("PATH", "/usr/bin")
        .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o"])
        .arg(&program)
        .arg(HELPER)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "{COMPILER} cannot be started: {}",
                atomos_error::said(&error)
            )
        });
    assert!(
        output.status.success(),
        "{HELPER} is not compiled: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    program
}

/// The test's program, started: asked case after case.
struct Glibc {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Glibc {
    fn started(program: &Path) -> Self {
        let mut child = atomos_testkit::run::orphanless(program)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| {
                panic!(
                    "{} cannot be started: {}",
                    program.display(),
                    atomos_error::said(&error)
                )
            });
        let input = child.stdin.take().expect("its input");
        let output = BufReader::new(child.stdout.take().expect("its output"));
        Self {
            child,
            input,
            output,
        }
    }

    /// What `getopt_long` says of the case at `index`.
    fn asked(&mut self, index: usize, case: &Case) -> Vec<Said> {
        let mut frame = Vec::new();
        let mut letters = Vec::new();
        if case.order == Order::RequireOrder {
            letters.push(b'+');
        }
        letters.push(b':');
        let mut longs = Vec::new();
        for switch in &case.table {
            let takes = match switch.takes {
                Takes::Nothing => 0,
                Takes::Required => 1,
                Takes::Optional => 2,
            };
            match (switch.short, switch.long) {
                (Some(letter), _) => {
                    letters.push(letter.byte());
                    letters.extend_from_slice(colons(switch.takes).as_bytes());
                }
                (None, Some(name)) => longs.push((name, takes, long(switch.key))),
                (None, None) => {}
            }
        }
        framed(&mut frame, &letters);
        number(&mut frame, longs.len());
        for (name, takes, value) in longs {
            framed(&mut frame, name.as_bytes());
            frame.extend_from_slice(&u32::to_ne_bytes(takes));
            frame.extend_from_slice(&value.to_ne_bytes());
        }
        number(&mut frame, usize::from(case.posixly_correct));
        number(&mut frame, case.words.len());
        for word in &case.words {
            framed(&mut frame, word.as_bytes());
        }
        let written = self
            .input
            .write_all(&frame)
            .and_then(|()| self.input.flush());
        if let Err(error) = written {
            self.ended(index, &error);
        }
        let mut said = Vec::new();
        loop {
            let part = self
                .part()
                .unwrap_or_else(|error| self.ended(index, &error));
            let done = !matches!(part, Said::Option(..));
            said.push(part);
            if done {
                return said;
            }
        }
    }

    /// The next part of an answer.
    fn part(&mut self) -> std::io::Result<Said> {
        let mut kind = [0_u8];
        self.output.read_exact(&mut kind)?;
        let first = self.number()?;
        let second = self.number()?;
        Ok(match kind[0] {
            b'o' => Said::Option(
                first,
                if second == 0 {
                    None
                } else {
                    Some(self.string()?)
                },
            ),
            b'd' => Said::Left(
                (0..first)
                    .map(|_| self.string())
                    .collect::<Result<_, _>>()?,
            ),
            b'e' => Said::Refused(first, second),
            other => {
                return Err(std::io::Error::other(format!(
                    "an answer of a kind it has not: {other:#04x}"
                )));
            }
        })
    }

    fn number(&mut self) -> std::io::Result<u32> {
        let mut bytes = [0_u8; 4];
        self.output.read_exact(&mut bytes)?;
        Ok(u32::from_ne_bytes(bytes))
    }

    fn string(&mut self) -> std::io::Result<Vec<u8>> {
        let mut bytes = vec![0_u8; usize::try_from(self.number()?).unwrap_or(usize::MAX)];
        self.output.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    /// The program asked no further: the case it was at, how it ended.
    fn ended(&mut self, index: usize, error: &std::io::Error) -> ! {
        let ended = match self.child.try_wait() {
            Ok(Some(status)) => format!("it ended: {status}"),
            Ok(None) => "it runs on".to_owned(),
            Err(asked) => format!("its end not read: {}", atomos_error::said(&asked)),
        };
        panic!(
            "the test's program of getopt_long stopped at case {index}, {}; {ended}",
            atomos_error::said(error)
        )
    }
}

/// `bytes` into a case's frame, its length first.
fn framed(frame: &mut Vec<u8>, bytes: &[u8]) {
    number(frame, bytes.len());
    frame.extend_from_slice(bytes);
}

fn number(frame: &mut Vec<u8>, number: usize) {
    frame.extend_from_slice(&u32::try_from(number).unwrap_or(u32::MAX).to_ne_bytes());
}

/// The cases at `indices`, each told to `differs` on one of the threads, its
/// own value made by `start` with each: the first ten differences it
/// found.
fn differences<T>(
    indices: impl Fn(usize) -> Option<usize> + Sync,
    start: impl Fn() -> T + Sync,
    differs: impl Fn(&mut T, usize, &Case) -> Option<String> + Sync,
) -> Vec<String> {
    let next = AtomicUsize::new(0);
    let found = Mutex::new(Vec::new());
    let threads = std::thread::available_parallelism().map_or(4, |count| count.get().min(64));
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                let mut own = start();
                // Ordering: Relaxed -- a counter that hands out distinct case indices; the
                // read-modify-write alone makes them unique, the differences go through
                // their mutex, and the scope's join orders them before they are read.
                while let Some(index) = indices(next.fetch_add(1, Ordering::Relaxed)) {
                    let case = case(index);
                    if let Some(difference) = differs(&mut own, index, &case) {
                        let mut found = found.lock().unwrap_or_else(PoisonError::into_inner);
                        if found.len() < 10 {
                            found.push(format!(
                                "case {index}: table {:?}, {:?}, POSIXLY_CORRECT {}, words {:?}\n  {difference}",
                                case.table, case.order, case.posixly_correct, case.words,
                            ));
                        }
                    }
                }
            });
        }
    });
    found.into_inner().unwrap_or_else(PoisonError::into_inner)
}

/// Verifies: REQ-ARG-1, REQ-ARG-2. Technique: differential, over a million
/// generated tables and command lines. Oracle: reference (glibc 2.41's
/// `getopt_long`, through the test's program).
#[test]
#[ignore = "an oracle: needs clang-19, and the mechanism stage runs it"]
fn the_scanner_reads_every_command_line_as_glibc_s_getopt_long_reads_it() {
    let directory = tempfile::tempdir().expect("a directory");
    let program = compiled(directory.path());
    let found = differences(
        |at| (at < CASES).then_some(at),
        || Glibc::started(&program),
        |glibc, index, case| {
            let read = said_by_the_scanner(case);
            let said = glibc.asked(index, case);
            (said != read).then(|| format!("glibc: {said:?}\n  scanner: {read:?}"))
        },
    );
    assert!(
        found.is_empty(),
        "the scanner departs from glibc:\n{}",
        found.join("\n")
    );
}

/// Verifies: REQ-ARG-1, REQ-ARG-2. Technique: differential, over a few
/// hundred of the generated cases. Oracle: reference (glibc 2.41's
/// `getopt_long`, through util-linux's `getopt(1)`): what it printed and
/// its first diagnostic held both to the scanner's reading, the words of
/// each refusal too, and to what the test's program says glibc returned --
/// the program the million are asked by asks glibc as `getopt(1)` does.
#[test]
#[ignore = "an oracle: needs getopt and clang-19, and the mechanism stage runs it"]
fn getopt_1_prints_what_the_scanner_reads_and_the_test_s_program_says() {
    let directory = tempfile::tempdir().expect("a directory");
    let program = compiled(directory.path());
    let found = differences(
        |at| (at < PROGRAM_CASES).then_some(at * (CASES / PROGRAM_CASES)),
        || Glibc::started(&program),
        |glibc, index, case| {
            let printed = printed_by_getopt(case);
            let (options, refusal) = expected(case);
            let (answered, refused) = printed_of(case, &glibc.asked(index, case));
            let agree = printed.agrees(&options, refusal.as_deref())
                && printed.agrees(&answered, refused.then_some(&b""[..]));
            (!agree).then(|| {
                format!(
                    "getopt(1): {:?} {:?}\n  scanner: {:?} {:?}\n  test's program: {:?} refused {refused}",
                    String::from_utf8_lossy(&printed.stdout),
                    String::from_utf8_lossy(&printed.stderr),
                    String::from_utf8_lossy(&options),
                    refusal.as_deref().map(String::from_utf8_lossy),
                    String::from_utf8_lossy(&answered),
                )
            })
        },
    );
    assert!(found.is_empty(), "getopt(1) departs:\n{}", found.join("\n"));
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
