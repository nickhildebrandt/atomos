// SPDX-License-Identifier: Apache-2.0

//! The foreign reader: libcups's own (`cupsRasterReadHeader2` and
//! `cupsRasterReadPixels`), through the converting command of CUPS's IPP
//! Everywhere printer -- `ippeveps`, which `ippeveprinter` runs for every
//! document it prints, run here as `ippeveprinter` runs it, on the file
//! with its `CONTENT_TYPE` -- takes every stream the writer makes, in both
//! formats and every encoding, and every case of the compression the
//! crate's tests hold to the standard (`tests/common/cases.rs`: its
//! samples, the runs and the repeats at their limits, lines repeated past
//! the repeat count that are not white): each page's size and bits as
//! libcups reads its header, and each line's bytes as libcups
//! decompresses them, which `ippeveps` writes out as the PostScript
//! image's data (ASCII85), held to the printer simulator's reading of the
//! same stream.
//!
//! Its limit: `ippeveps` reads a page of device CMYK's header and refuses
//! to draw it ("Unsupported color space"), so of `cmyk_8` libcups judges
//! the header alone, and the simulator's reader the lines. Apple Raster
//! has no public specification: writer and simulator follow CUPS's
//! `raster-stream.c`, and this is the check that the two did not share a
//! mistake.
//!
//! `ippeveps` is a tool of the build machines (`cups-ipp-utils`, a row of
//! `ci/tools.tsv`), and the mechanism stage runs this; where it is
//! missing, the test fails, as an oracle missing is no pass.

mod common;

use atomos_printer_raster::{Encoding, Format, Halftone, Page, SheetBack, Side, Sides, Tone};
use atomos_syscall_process::random::Seeded;
use atomos_testkit::timeout::Timeout;
use atomos_testkit_servers::printer_raster::Header;

/// Every encoding atomos writes.
const ENCODINGS: [Encoding; 8] = [
    Encoding::Grey(Tone::Continuous),
    Encoding::Grey(Tone::Thresholded),
    Encoding::Rgb(Tone::Continuous),
    Encoding::Rgb(Tone::Thresholded),
    Encoding::Cmyk(Tone::Continuous),
    Encoding::Cmyk(Tone::Thresholded),
    Encoding::Black(Halftone::Dither),
    Encoding::Black(Halftone::Threshold),
];

/// What `ippeveps` said of a stream: each page's header as libcups read
/// it (width, height, bits a pixel), each of its lines that is not blank
/// by its place counted from the page's foot (`ippeveps` draws no blank
/// line, and places each by `<n> L`) and its bytes, and what it refused;
/// and the start of the PostScript, for a failure's message.
struct Converted {
    headers: Vec<(u32, u32, u32)>,
    lines: Vec<Vec<(u32, Vec<u8>)>>,
    errors: Vec<String>,
    start: String,
}

/// `stream`, a file of `format`, converted by `ippeveps`.
fn converted(directory: &std::path::Path, format: Format, stream: &[u8]) -> Converted {
    let path = directory.join("document");
    std::fs::write(&path, stream).expect("the document is written");
    let out = atomos_testkit::run::Run::new("/usr/sbin/ippeveps")
        .args([path.display().to_string()])
        .env("CONTENT_TYPE", format.word())
        .timeout(Timeout::Scenario)
        .output()
        .expect("ippeveps runs: cups-ipp-utils is a tool of the build machines (ci/tools.tsv)");
    assert!(out.status.success(), "ippeveps ended {:?}", out.status);
    let said = String::from_utf8_lossy(&out.stderr);
    let headers = said
        .lines()
        .filter_map(|line| line.strip_prefix("DEBUG: Page "))
        .map(|page| {
            let size = page.split_once(": ").expect("a page's size").1;
            let numbers: Vec<u32> = size
                .split('x')
                .map(|number| number.parse().expect("a number"))
                .collect();
            (numbers[0], numbers[1], numbers[2])
        })
        .collect();
    let errors = said
        .lines()
        .filter(|line| line.starts_with("ERROR:"))
        .map(str::to_owned)
        .collect();
    let postscript = String::from_utf8_lossy(&out.stdout);
    let mut lines: Vec<Vec<(u32, Vec<u8>)>> = Vec::new();
    let mut data: Option<(u32, String)> = None;
    for line in postscript.lines() {
        if line.starts_with("%%Page:") {
            lines.push(Vec::new());
        } else if let Some((place, text)) = &mut data {
            text.push_str(line);
            if line.ends_with("~>") {
                let page = lines.last_mut().expect("a page");
                page.push((*place, ascii85(text.trim_end_matches("~>"))));
                data = None;
            }
        } else if let Some(Ok(place)) = line.strip_suffix(" L").map(str::parse::<u32>) {
            data = Some((place, String::new()));
        }
    }
    Converted {
        headers,
        lines,
        errors,
        start: postscript.chars().take(3000).collect(),
    }
}

/// `text` decoded from ASCII85 (PostScript Language Reference, section
/// 3.13.3): five characters four bytes, `z` four zeros, a last group of
/// fewer characters padded with `u`.
fn ascii85(text: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut group = Vec::new();
    for character in text.bytes().filter(|byte| !byte.is_ascii_whitespace()) {
        if character == b'z' && group.is_empty() {
            bytes.extend([0; 4]);
            continue;
        }
        group.push(u32::from(character - b'!'));
        if group.len() == 5 {
            bytes.extend(digits(&group).to_be_bytes());
            group.clear();
        }
    }
    if !group.is_empty() {
        let kept = group.len() - 1;
        group.resize(5, 84);
        bytes.extend(&digits(&group).to_be_bytes()[..kept]);
    }
    bytes
}

/// The number five base-85 digits make.
fn digits(group: &[u32]) -> u32 {
    group.iter().fold(0_u32, |value, &digit| {
        value.wrapping_mul(85).wrapping_add(digit)
    })
}

/// A band of `columns` by `lines` pixels in `encoding`'s space, of samples
/// the workspace's one seeded stream begun at `seed` chooses, runs among
/// them.
fn band(columns: u32, lines: u32, encoding: Encoding, seed: u64) -> Vec<u8> {
    let size = usize::try_from(columns * lines).expect("a size") * encoding.space().samples();
    let mut stream = Seeded::new(seed);
    let mut samples = Vec::with_capacity(size);
    while samples.len() < size {
        let [value, length, ..] = stream.draw().to_be_bytes();
        let run = if length % 4 == 0 {
            usize::from(length)
        } else {
            1
        };
        samples.extend(std::iter::repeat_n(
            value,
            run.min(size - samples.len()).max(1),
        ));
    }
    samples
}

/// `pages`, one size and encoding, written as a stream in `format`, held
/// to libcups's reading of it: each page's size and bits, and each line it
/// draws (every line that is not blank) the bytes the simulator's reader
/// reads; of device CMYK, the first header alone and `ippeveps`'s refusal.
fn held(directory: &std::path::Path, format: Format, pages: &[(Page, Vec<u8>)], what: &str) {
    let stream = common::written(format, pages);
    let read = common::read(&stream);
    let converted = converted(directory, format, &stream);
    let what = format!("{format:?} {what}; ippeveps wrote:\n{}", converted.start);
    let encoding = pages[0].0.encoding;
    let bitmap = pages[0].0.bitmap(format).expect("a page written");
    let (columns, lines, bits) = (bitmap.columns, bitmap.lines, encoding.bits());
    if let Encoding::Cmyk(_) = encoding {
        assert_eq!(converted.headers, [(columns, lines, bits)], "{what}");
        assert_eq!(
            converted.errors,
            ["ERROR: Unsupported color space, aborting."],
            "{what}"
        );
        return;
    }
    assert_eq!(converted.errors, Vec::<String>::new(), "{what}");
    assert_eq!(
        converted.headers,
        vec![(columns, lines, bits); pages.len()],
        "{what}"
    );
    assert_eq!(converted.lines.len(), pages.len(), "{what}");
    // A blank line: white paper, no colour in sGray and sRGB, no black in
    // black_1.
    let blank = if let Encoding::Black(_) = encoding {
        0
    } else {
        0xff
    };
    for (page, drawn) in read.pages.iter().zip(&converted.lines) {
        let expected: Vec<&[u8]> = page.pixels.chunks(page.header.bytes()).collect();
        let mut drawn = drawn.iter().peekable();
        for (index, expected) in (0..lines).zip(expected) {
            match drawn.next_if(|(place, _)| *place == lines - 1 - index) {
                Some((_, line)) => assert_eq!(line.as_slice(), expected, "{what}"),
                None => assert!(
                    expected.iter().all(|&byte| byte == blank),
                    "line {index} not drawn: {what}"
                ),
            }
        }
        assert_eq!(drawn.next(), None, "{what}");
        if let Header::Pwg(header) = &page.header {
            assert_eq!(
                header.total_pages,
                u32::try_from(pages.len()).expect("a count"),
                "{what}"
            );
        }
    }
}

#[test]
#[ignore = "an oracle: needs ippeveps, and the mechanism stage runs it"]
fn libcups_reads_every_stream_as_the_simulator_reads_it() {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let mut seed = 0x5DEE_CE66_D1CE_4E5B;
    for format in [Format::Pwg, Format::Apple] {
        for encoding in ENCODINGS {
            if encoding.word(format).is_none() {
                continue;
            }
            for (columns, lines) in [(1, 1), (7, 3), (129, 2), (300, 257), (2480, 40)] {
                seed += 2;
                let front = common::page(columns, lines, encoding);
                let back = Page {
                    sides: Sides::TwoLongEdge,
                    side: Side::Back(SheetBack::Rotated),
                    ..front.clone()
                };
                let size = band(columns, lines, encoding, seed).len();
                let pages = [
                    (front.clone(), band(columns, lines, encoding, seed)),
                    (back, band(columns, lines, encoding, seed + 1)),
                    (front, vec![255; size]),
                ];
                held(
                    directory.path(),
                    format,
                    &pages,
                    &format!("{encoding:?} {columns}x{lines}"),
                );
            }
        }
    }
}

#[test]
#[ignore = "an oracle: needs ippeveps, and the mechanism stage runs it"]
fn libcups_reads_every_compression_case_as_the_simulator_reads_it() {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    for case in common::cases::every() {
        for format in [Format::Pwg, Format::Apple] {
            if case.encoding.word(format).is_none() {
                continue;
            }
            let page = common::page(case.columns, case.lines, case.encoding);
            held(
                directory.path(),
                format,
                &[(page, case.band.clone())],
                &case.name,
            );
        }
    }
}
