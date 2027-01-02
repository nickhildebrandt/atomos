// SPDX-License-Identifier: Apache-2.0

//! QR codes as cameras and other programs met them: the photographs and
//! pictures of `tests/fixtures/photographs`, rqrr's and `ZXing`'s, each read
//! as it is and turned clockwise by 90, 180 and 270 degrees, since a camera
//! meets a symbol turned any way. The requirement: the Camera reads a
//! photographed code with the text another implementation reads from it --
//! at least as many pictures of each set as it reads today, and never a
//! wrong text --, and no picture makes it panic.
//!
//! The manifest, `fixtures/photographs/manifest.tsv`, names each file's
//! source, commit, licence and SHA-256, its set and the payloads it holds.
//! Each picture is decoded by atomos's own decoders, atomos-jpeg and `png`,
//! and made 8-bit luminance: a colour pixel by Rec. 601's luma, 0.299 R +
//! 0.587 G + 0.114 B rounded, and a pixel's alpha laid over white -- the
//! pixel `ZXing`'s black-box tests hold their texts to, read through its
//! `BufferedImageLuminanceSource`. No picture of the corpus has more than
//! `MOST_PIXELS` -- the largest, rqrr's `should-not-panic-2.jpg`, has 2625
//! by 3500 --, so none is scaled down; a larger one added is refused by
//! `Grey::new` and fails the test reading it.
//!
//! A picture is judged by every payload its reading gives:
//!
//! - **read**: every payload the manifest names is read, and no other; of a
//!   picture the reference reads no payload from, none is read;
//! - **wrong**: a payload is read that is none the manifest names, in
//!   character sets the test converts: the ceiling is nought;
//! - **charset**: a payload is read whose text the test cannot make -- a
//!   run in a character set it does not convert, or one with no ECI whose
//!   bytes beyond ASCII neither UTF-8, ISO/IEC 8859-1 nor half-width
//!   Shift JIS make the expected text: neither read nor wrong, listed;
//! - **unread**: none of these.
//!
//! A payload is its expected text where its bytes are the text's, or where
//! its runs, each converted, are: UTF-8 and US-ASCII as they are, ISO/IEC
//! 8859-1 byte by byte, Shift JIS where it holds ASCII and half-width
//! katakana alone (bytes 0xA1 to 0xDF are U+FF61 to U+FF9F, as Java's
//! `Shift_JIS` reads them), and a run with no ECI as UTF-8, ISO/IEC 8859-1
//! or that half-width Shift JIS -- the three `ZXing`'s guess of an
//! undesignated run chooses between. The pictures whose reference asserts
//! no payload (the manifest's `unjudged`) are only read without a panic.
//!
//! A picture read is also held to its margin, the manifest's `corrected`
//! column: the codewords atomos-qr corrected reading it at each turn, all
//! its symbols together. Read correcting more, it is read with a thinner
//! margin -- nearer to not being read --, and the test fails as for a floor
//! missed; read correcting fewer, or where none is recorded, it is said, to
//! be recorded.
//!
//! Each set's test prints a table -- set, rotation, read, floor, wrong,
//! charset, total and the time of the reads alone -- and the pictures not
//! read, so that a floor beaten is seen and raised.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_budget::{Budget, Limits};
use atomos_jpeg::{Damage, Jpeg, Output, Size};
use atomos_qr::{CharacterSet, Code, Error, Grey, Payload, Run, read};

/// The turns every picture is read at, in quarter turns clockwise.
const QUARTER_TURNS: [usize; 4] = [0, 1, 2, 3];

/// The most symbols one reading gives.
const MOST_SYMBOLS: usize = 8;

/// The corpus's directory.
fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/photographs")
}

/// What the reference reads from a picture.
#[derive(Debug)]
enum Expected {
    /// These payloads, every one, and no other.
    Texts(Vec<Vec<u8>>),
    /// No payload: the reference finds the symbol past correction.
    Nothing,
    /// Nothing asserted: the picture is only read without a panic.
    Unjudged,
}

/// One picture of the manifest.
#[derive(Debug)]
struct Picture {
    /// Its path below the corpus's directory.
    path: String,
    /// The set it belongs to: its condition.
    set: String,
    /// What the reference reads from it.
    expected: Expected,
    /// The codewords atomos-qr corrects reading it, at each turn of
    /// [`QUARTER_TURNS`] -- the margin it reads with --, `None` where it
    /// reads none of it.
    margins: [Option<usize>; 4],
}

/// Every picture the manifest names, in its order.
fn manifest() -> Vec<Picture> {
    let path = corpus().join("manifest.tsv");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            let [path, _, _, _, _, _, set, expected, _, corrected] = fields[..] else {
                panic!("a row of the manifest has ten fields: {line}");
            };
            Picture {
                path: path.to_owned(),
                set: set.to_owned(),
                expected: expected_of(expected),
                margins: margins_of(corrected),
            }
        })
        .collect()
}

/// What the manifest's `expected` column says.
fn expected_of(column: &str) -> Expected {
    if column.starts_with("none: ") {
        return Expected::Nothing;
    }
    if column.starts_with("unjudged: ") {
        return Expected::Unjudged;
    }
    Expected::Texts(
        column
            .split(' ')
            .map(|name| {
                let file = name.strip_prefix("hex:").unwrap_or_else(|| {
                    panic!("an expected payload is hex:<file>, none: or unjudged:, not {column}")
                });
                let digits = std::fs::read_to_string(corpus().join(file))
                    .unwrap_or_else(|error| panic!("{file}: {}", atomos_error::said(&error)));
                unhexed(digits.trim_end_matches('\n'))
                    .unwrap_or_else(|| panic!("{file} holds two hexadecimal digits a byte"))
            })
            .collect(),
    )
}

/// What the manifest's `corrected` column says: a count, or `-`, for each
/// of the four turns.
fn margins_of(column: &str) -> [Option<usize>; 4] {
    let counts: Vec<Option<usize>> = column
        .split(' ')
        .map(|count| {
            (count != "-").then(|| {
                count.parse().unwrap_or_else(|_| {
                    panic!("a margin is a count of codewords or -, not {count}")
                })
            })
        })
        .collect();
    counts
        .try_into()
        .unwrap_or_else(|counts: Vec<Option<usize>>| {
            panic!(
                "the corrected column holds four margins, not {}",
                counts.len()
            )
        })
}

/// The bytes two hexadecimal digits each of `digits` write, or `None` where
/// they are not such pairs.
fn unhexed(digits: &str) -> Option<Vec<u8>> {
    let (pairs, []) = digits.as_bytes().as_chunks::<2>() else {
        return None;
    };
    pairs
        .iter()
        .map(|&[high, low]| {
            let digit = |byte: u8| char::from(byte).to_digit(16);
            u8::try_from(digit(high)? * 16 + digit(low)?).ok()
        })
        .collect()
}

/// A picture's luminance, row after row with no padding.
#[derive(Debug)]
struct Plane {
    width: usize,
    height: usize,
    pixels: Vec<u8>,
}

/// The picture at `path` below the corpus, decoded and made luminance.
fn decoded(path: &str) -> Plane {
    let bytes = std::fs::read(corpus().join(path))
        .unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)));
    match Path::new(path)
        .extension()
        .and_then(|extension| extension.to_str())
    {
        Some("jpg") => jpeg(&bytes),
        Some("png") => png(&bytes),
        _ => panic!("{path} is neither a JPEG nor a PNG"),
    }
}

/// A JPEG decoded by atomos-jpeg for a screen: grey as grey, any other as
/// RGB; its damage concealed, as the decoder's own default reads it (the
/// corpus holds pictures cut short on purpose, rqrr's among them).
fn jpeg(bytes: &[u8]) -> Plane {
    let budget = Budget::new(Limits::UNLIMITED);
    let decoded = Jpeg::read(bytes, Damage::Concealed, &budget)
        .and_then(|jpeg| jpeg.decode(Output::Screen, Size::Whole, &budget))
        .expect("the JPEG decodes");
    let width = usize::try_from(decoded.width).expect("a width is an index");
    let height = usize::try_from(decoded.height).expect("a height is an index");
    Plane {
        width,
        height,
        pixels: luminance(&decoded.samples, width * height),
    }
}

/// A PNG decoded by `png`: its palette and transparency expanded, its
/// samples made eight bits.
fn png(bytes: &[u8]) -> Plane {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().expect("the PNG's header decodes");
    let length = reader
        .output_buffer_size()
        .expect("the PNG's size is bounded");
    let mut samples = vec![0; length];
    let output = reader.next_frame(&mut samples).expect("the PNG decodes");
    samples.truncate(output.buffer_size());
    let width = usize::try_from(output.width).expect("a width is an index");
    let height = usize::try_from(output.height).expect("a height is an index");
    Plane {
        width,
        height,
        pixels: luminance(&samples, width * height),
    }
}

/// `pixels` pixels of as many samples each as `samples` holds -- grey, grey
/// and alpha, RGB or RGBA -- as luminance: Rec. 601's luma, laid over white
/// by its alpha.
fn luminance(samples: &[u8], pixels: usize) -> Vec<u8> {
    assert!(
        pixels > 0 && samples.len().is_multiple_of(pixels),
        "{} samples are no whole number of samples for each of {pixels} pixels",
        samples.len()
    );
    let channels = samples.len() / pixels;
    samples
        .chunks_exact(channels)
        .map(|pixel| {
            let (luma, alpha) = match *pixel {
                [grey] => (u32::from(grey), 255),
                [grey, alpha] => (u32::from(grey), u32::from(alpha)),
                [red, green, blue] => (luma(red, green, blue), 255),
                [red, green, blue, alpha] => (luma(red, green, blue), u32::from(alpha)),
                _ => panic!("a pixel of {channels} samples"),
            };
            let over_white = (luma * alpha + 255 * (255 - alpha) + 127) / 255;
            u8::try_from(over_white).expect("a luminance is a byte")
        })
        .collect()
}

/// Rec. 601's luma of a colour, rounded.
fn luma(red: u8, green: u8, blue: u8) -> u32 {
    (299 * u32::from(red) + 587 * u32::from(green) + 114 * u32::from(blue) + 500) / 1000
}

/// `plane` turned clockwise by `quarters` quarter turns.
fn turned(plane: &Plane, quarters: usize) -> Plane {
    let (from_width, from_height) = (plane.width, plane.height);
    let (width, height) = if quarters.is_multiple_of(2) {
        (from_width, from_height)
    } else {
        (from_height, from_width)
    };
    let mut pixels = Vec::with_capacity(width * height);
    for y in 0..height {
        for x in 0..width {
            let (from_x, from_y) = match quarters % 4 {
                0 => (x, y),
                1 => (y, from_height - 1 - x),
                2 => (from_width - 1 - x, from_height - 1 - y),
                _ => (from_width - 1 - y, x),
            };
            pixels.push(plane.pixels[from_y * from_width + from_x]);
        }
    }
    Plane {
        width,
        height,
        pixels,
    }
}

/// Every symbol read from `plane`.
fn codes(plane: &Plane) -> Vec<Result<Code, Error>> {
    let image = Grey::new(plane.width, plane.height, plane.width, &plane.pixels)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    read(&image)
}

/// How a payload read compares with an expected text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Comparison {
    /// It is the text.
    Same,
    /// It is not, in character sets the test converts.
    Different,
    /// Its text cannot be made: a character set the test does not convert.
    Undecidable,
}

/// `payload` compared with `text`.
fn compared(payload: &Payload, text: &[u8]) -> Comparison {
    if payload.bytes() == text {
        return Comparison::Same;
    }
    let guesses = [
        CharacterSet::Utf8,
        CharacterSet::Iso8859_1,
        CharacterSet::ShiftJis,
    ];
    let same = guesses.into_iter().any(|guess| {
        payload
            .runs()
            .iter()
            .map(|run| converted(&run.bytes, run.character_set.unwrap_or(guess)))
            .collect::<Option<String>>()
            .is_some_and(|converted| converted.as_bytes() == text)
    });
    if same {
        Comparison::Same
    } else if payload.runs().iter().all(decidable) {
        Comparison::Different
    } else {
        Comparison::Undecidable
    }
}

/// Whether `run`'s text is certain: ASCII in a character set that keeps
/// it, or a character set the test converts whole.
fn decidable(run: &Run) -> bool {
    match run.character_set {
        Some(CharacterSet::Utf8 | CharacterSet::Ascii | CharacterSet::Iso8859_1) => true,
        Some(CharacterSet::ShiftJis) => half_width(&run.bytes).is_some(),
        Some(CharacterSet::Utf16BigEndian) => false,
        _ => run.bytes.is_ascii(),
    }
}

/// `bytes` as text in `set`, where the test converts it.
fn converted(bytes: &[u8], set: CharacterSet) -> Option<String> {
    match set {
        CharacterSet::Utf8 => String::from_utf8(bytes.to_vec()).ok(),
        CharacterSet::Ascii => bytes
            .is_ascii()
            .then(|| bytes.iter().map(|&byte| char::from(byte)).collect()),
        CharacterSet::Iso8859_1 => Some(bytes.iter().map(|&byte| char::from(byte)).collect()),
        CharacterSet::ShiftJis => half_width(bytes),
        _ => None,
    }
}

/// `bytes` as Shift JIS where they are ASCII and half-width katakana alone.
fn half_width(bytes: &[u8]) -> Option<String> {
    bytes
        .iter()
        .map(|&byte| match byte {
            0x00..=0x7f => Some(char::from(byte)),
            0xa1..=0xdf => char::from_u32(0xff61 + u32::from(byte - 0xa1)),
            _ => None,
        })
        .collect()
}

/// How a picture's reading is judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Read,
    Wrong,
    Charset,
    Unread,
}

/// The reading `codes` of a picture whose reference reads `texts`.
fn verdict(texts: &[Vec<u8>], codes: &[Result<Code, Error>]) -> Verdict {
    let mut found = vec![false; texts.len()];
    let mut undecided = false;
    for code in codes.iter().flatten() {
        let comparisons: Vec<Comparison> = texts
            .iter()
            .map(|text| compared(&code.payload, text))
            .collect();
        let same = |index: usize| comparisons[index] == Comparison::Same;
        let index = (0..texts.len())
            .find(|&index| same(index) && !found[index])
            .or_else(|| (0..texts.len()).find(|&index| same(index)));
        if let Some(index) = index {
            found[index] = true;
        } else if comparisons.contains(&Comparison::Undecidable) {
            undecided = true;
        } else {
            return Verdict::Wrong;
        }
    }
    if found.iter().all(|&found| found) && !undecided {
        Verdict::Read
    } else if undecided {
        Verdict::Charset
    } else {
        Verdict::Unread
    }
}

/// What a reading gave, each symbol's payload or error in a line's part.
fn said(codes: &[Result<Code, Error>]) -> String {
    let parts: Vec<String> = codes
        .iter()
        .map(|code| match code {
            Ok(code) => {
                let sets: Vec<&str> = code
                    .payload
                    .runs()
                    .iter()
                    .map(|run| run.character_set.map_or("none", CharacterSet::word))
                    .collect();
                format!(
                    "{:?} [{}]",
                    String::from_utf8_lossy(&code.payload.bytes()),
                    sets.join(", ")
                )
            }
            Err(error) => format!("not read: {}", atomos_error::said(error)),
        })
        .collect();
    if parts.is_empty() {
        "no symbol found".to_owned()
    } else {
        parts.join("; ")
    }
}

/// The pictures of one set at one turn, as judged.
#[derive(Debug, Default)]
struct Tally {
    read: usize,
    wrong: usize,
    charset: usize,
    total: usize,
    time: Duration,
    /// What was read wrong, in a character set not converted, or not read,
    /// and the margins to record.
    findings: Vec<String>,
    /// The pictures read with a thinner margin than the manifest records.
    thinner: Vec<String>,
}

/// The pictures of `set` read at every turn, the table printed, and the
/// reads held to `floors` -- one a turn -- and to no wrong text.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn black_box(set: &str, floors: [usize; 4]) {
    let pictures: Vec<(Picture, Plane)> = manifest()
        .into_iter()
        .filter(|picture| picture.set == set && !matches!(picture.expected, Expected::Unjudged))
        .map(|picture| {
            let plane = decoded(&picture.path);
            (picture, plane)
        })
        .collect();
    assert!(!pictures.is_empty(), "the manifest names pictures of {set}");
    let mut table = format!(
        "{:<16} {:>8} {:>5} {:>5} {:>5} {:>7} {:>5} {:>9}\n",
        "set", "rotation", "read", "floor", "wrong", "charset", "total", "time ms"
    );
    let mut failures = Vec::new();
    for (quarters, floor) in QUARTER_TURNS.into_iter().zip(floors) {
        let degrees = quarters * 90;
        let tally = tallied(&pictures, quarters);
        let milliseconds = tally.time.as_millis();
        let (read, wrong, charset, total) = (tally.read, tally.wrong, tally.charset, tally.total);
        writeln!(
            table,
            "{set:<16} {degrees:>8} {read:>5} {floor:>5} {wrong:>5} {charset:>7} {total:>5} {milliseconds:>9}"
        )
        .expect("a string takes a line");
        for finding in &tally.findings {
            writeln!(table, "    at {degrees}: {finding}").expect("a string takes a line");
        }
        if read < floor {
            failures.push(format!(
                "{set} at {degrees}: {read} read, fewer than the floor {floor}"
            ));
        }
        if read > floor {
            writeln!(
                table,
                "    at {degrees}: {read} read beats the floor {floor}: raise it"
            )
            .expect("a string takes a line");
        }
        if wrong > 0 {
            failures.push(format!(
                "{set} at {degrees}: {wrong} read wrong, the ceiling is nought"
            ));
        }
        failures.extend(
            tally
                .thinner
                .iter()
                .map(|thinner| format!("{set} at {degrees}: {thinner}")),
        );
    }
    println!("{table}");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The pictures read at `quarters` quarter turns, and judged.
fn tallied(pictures: &[(Picture, Plane)], quarters: usize) -> Tally {
    let mut tally = Tally::default();
    for (picture, plane) in pictures {
        let plane = turned(plane, quarters);
        let started = Instant::now();
        let codes = codes(&plane);
        tally.time += started.elapsed();
        tally.total += 1;
        let texts: &[Vec<u8>] = match &picture.expected {
            Expected::Texts(texts) => texts,
            Expected::Nothing | Expected::Unjudged => &[],
        };
        let judged = match verdict(texts, &codes) {
            Verdict::Read => {
                tally.read += 1;
                if !texts.is_empty() {
                    margin(&mut tally, picture, quarters, &codes);
                }
                continue;
            }
            Verdict::Wrong => {
                tally.wrong += 1;
                "WRONG"
            }
            Verdict::Charset => {
                tally.charset += 1;
                "charset"
            }
            Verdict::Unread => "not read",
        };
        tally
            .findings
            .push(format!("{judged} {}: {}", picture.path, said(&codes)));
    }
    tally
}

/// The margin `picture` is read with at `quarters` -- the codewords
/// corrected in `codes`, all its symbols together -- held to the one the
/// manifest records: more corrected is a thinner margin and fails, fewer
/// or none recorded is said, to be recorded.
fn margin(tally: &mut Tally, picture: &Picture, quarters: usize, codes: &[Result<Code, Error>]) {
    let corrected: usize = codes
        .iter()
        .flatten()
        .map(|code| code.corrected_codewords)
        .sum();
    let path = &picture.path;
    match picture.margins[quarters] {
        Some(recorded) if corrected > recorded => tally.thinner.push(format!(
            "{path} read correcting {corrected} codewords, more than the {recorded} recorded: a thinner margin"
        )),
        Some(recorded) if corrected < recorded => tally.findings.push(format!(
            "margin {path}: {corrected} codewords corrected, fewer than the {recorded} recorded: record it"
        )),
        Some(_) => {}
        None => tally.findings.push(format!(
            "margin {path}: {corrected} codewords corrected, where the manifest records none: record it"
        )),
    }
}

/// Verifies: REQ-QR-10. Technique: scenario. Oracle: reference.
#[test]
fn the_pictures_of_rqrr_s_full_set_read_at_least_their_floor_and_none_wrong() {
    black_box("rqrr/full", [3, 3, 3, 2]);
}

/// Verifies: REQ-QR-10. Technique: scenario. Oracle: reference.
#[test]
fn the_pictures_of_rqrr_s_errors_set_give_no_payload() {
    black_box("rqrr/errors", [2, 2, 2, 2]);
}

/// Verifies: REQ-QR-10. Technique: scenario. Oracle: reference.
#[test]
fn the_pictures_of_zxing_s_qrcode_2_set_read_at_least_their_floor_and_none_wrong() {
    black_box("zxing/qrcode-2", [25, 23, 25, 24]);
}

/// Verifies: REQ-QR-10. Technique: scenario. Oracle: reference.
#[test]
fn the_pictures_of_zxing_s_qrcode_5_set_read_at_least_their_floor_and_none_wrong() {
    black_box("zxing/qrcode-5", [16, 16, 19, 17]);
}

/// Verifies: REQ-QR-7. Technique: scenario. Oracle: invariant.
#[test]
fn every_picture_of_the_corpus_reads_without_a_panic_at_every_turn() {
    // rqrr's crash regressions among them, should-not-panic-1.jpg and -2.
    for picture in manifest() {
        let plane = decoded(&picture.path);
        for quarters in QUARTER_TURNS {
            let codes = codes(&turned(&plane, quarters));
            assert!(
                codes.len() <= MOST_SYMBOLS,
                "{} at {} degrees: {} symbols, more than {MOST_SYMBOLS}",
                picture.path,
                quarters * 90,
                codes.len()
            );
        }
    }
}
