// SPDX-License-Identifier: Apache-2.0

//! The read rate over a seeded corpus of degraded symbols (CONTRIBUTING
//! §7, a reader of captured input; measurement 0331): symbols written by
//! the crate's one encoder, drawn as a camera sees them at three pixels a
//! module -- clean, turned, seen in perspective, blurred, with noise and
//! salt, at a smaller scale, light on dark, mirrored, with a quiet zone
//! cut short into clutter, with finder patterns of rounded corners as some
//! phones draw them for sharing a Wi-Fi network (rqrr's issue 45) -- and
//! read back. The requirement: for each condition at least its floor of
//! symbols is read, no symbol at all is read as another payload than the
//! one written, and none is read correcting more codewords than
//! `fixtures/corpus/margins.tsv` records for it -- a thinner margin. A
//! floor and a margin are what was measured when they were set; a reader
//! that reads more, or with a wider margin, is reported, and they are
//! recorded anew.

mod common;

use std::fmt::Write as _;

use atomos_qr::{ErrorCorrectionLevel, Grey, Segment, encode, read};

use common::{Placed, Symbol, real, rendered, turned, whole};

/// The versions the corpus writes: version 1, which has no alignment
/// pattern; 2 and 5, one; 7, the first with version information; 10, the
/// first with longer character counts.
const VERSIONS: [u8; 5] = [1, 2, 5, 7, 10];

/// The levels.
const LEVELS: [ErrorCorrectionLevel; 4] = [
    ErrorCorrectionLevel::Low,
    ErrorCorrectionLevel::Medium,
    ErrorCorrectionLevel::Quartile,
    ErrorCorrectionLevel::High,
];

/// Pixels a module.
const MODULE: f64 = 3.0;

/// A condition a symbol is seen in.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Condition {
    /// Upright, sharp.
    Clean,
    /// Turned by the degrees.
    Turned(f64),
    /// Its corners moved inward by the share of its side, unevenly: a
    /// camera held at an angle.
    Perspective(f64),
    /// Blurred by a Gaussian of the standard deviation, in pixels.
    Blurred(f64),
    /// Each pixel moved by up to the amplitude, up or down.
    Noise(u8),
    /// The share of pixels set black or white.
    Salt(f64),
    /// Drawn at the pixels a module.
    Scaled(f64),
    /// Light on dark.
    Inverted,
    /// Seen from behind.
    Mirrored,
    /// Its quiet zone cut to the modules, with clutter beyond.
    QuietZone(f64),
    /// Its finder patterns' corners rounded by the radius in modules: 3.5
    /// makes their rings and stones circles.
    Rounded(f64),
}

impl Condition {
    /// The condition's name in the table.
    fn name(self) -> String {
        match self {
            Self::Clean => "clean".to_owned(),
            Self::Turned(degrees) => format!("turned {degrees} degrees"),
            Self::Perspective(share) => format!("perspective {share}"),
            Self::Blurred(sigma) => format!("blur {sigma} px"),
            Self::Noise(amplitude) => format!("noise {amplitude}"),
            Self::Salt(share) => format!("salt {share}"),
            Self::Scaled(module) => format!("scale {module} px"),
            Self::Inverted => "inverted".to_owned(),
            Self::Mirrored => "mirrored".to_owned(),
            Self::QuietZone(modules) => format!("quiet zone {modules}"),
            Self::Rounded(radius) => format!("rounded finders {radius}"),
        }
    }
}

/// Each condition and its floor: how many of the corpus's twenty symbols
/// it reads at least (measurement 0331).
const FLOORS: [(Condition, usize); 20] = [
    (Condition::Clean, 20),
    (Condition::Turned(7.0), 16),
    (Condition::Turned(30.0), 18),
    (Condition::Turned(45.0), 8),
    (Condition::Perspective(0.1), 12),
    (Condition::Perspective(0.2), 9),
    (Condition::Blurred(0.5), 20),
    (Condition::Blurred(1.0), 20),
    (Condition::Noise(30), 20),
    (Condition::Noise(60), 20),
    (Condition::Salt(0.02), 14),
    (Condition::Scaled(2.3), 20),
    (Condition::Scaled(4.6), 20),
    (Condition::Inverted, 20),
    (Condition::Mirrored, 20),
    (Condition::QuietZone(1.0), 20),
    (Condition::QuietZone(0.0), 19),
    (Condition::Rounded(1.0), 16),
    (Condition::Rounded(2.0), 0),
    (Condition::Rounded(3.5), 0),
];

/// A deterministic generator: a linear congruential one, its high bits.
struct Seeded(u32);

impl Seeded {
    /// The next number below `bound`.
    fn below(&mut self, bound: u32) -> u32 {
        self.0 = self.0.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (self.0 >> 8) % bound.max(1)
    }
}

/// The payload of the corpus's symbol of `version` at `level`: text that
/// fills it, the longest that still fits that version.
fn payload(version: u8, level: ErrorCorrectionLevel) -> (Vec<u8>, Symbol) {
    let text = format!("atomos-qr corpus, version {version} at {level}: ");
    let mut best = None;
    for length in 1..400 {
        let payload: Vec<u8> = text.bytes().cycle().take(length).collect();
        match encode(&[Segment::bytes(&payload)], level, None) {
            Ok(symbol) if symbol.side() == 17 + 4 * usize::from(version) => {
                best = Some((payload, Symbol::of(&symbol)));
            }
            Ok(symbol) if symbol.side() > 17 + 4 * usize::from(version) => break,
            _ => {}
        }
    }
    best.unwrap_or_else(|| panic!("a payload of version {version} at {level}"))
}

/// The image of `symbol` in `condition`: its side and its pixels.
fn drawn(symbol: &Symbol, condition: Condition, seed: &mut Seeded) -> (usize, Vec<u8>) {
    let symbol = if condition == Condition::Mirrored {
        symbol.transposed()
    } else {
        symbol.clone()
    };
    let module = match condition {
        Condition::Scaled(module) => module,
        _ => MODULE,
    };
    let quiet = match condition {
        Condition::QuietZone(modules) => modules,
        _ => common::QUIET_ZONE,
    };
    let span = real(symbol.side) + 2.0 * common::QUIET_ZONE;
    let edge = span * module;
    let margin = 6.0 * module;
    let size = whole((edge + 2.0 * margin).ceil());
    let centre = (real(size) / 2.0, real(size) / 2.0);
    let corners = match condition {
        Condition::Turned(degrees) => turned(centre, edge, degrees),
        Condition::Perspective(share) => {
            let inset = edge * share;
            let [top_left, top_right, bottom_right, bottom_left] = turned(centre, edge, 0.0);
            [
                top_left,
                (top_right.0 - inset, top_right.1 + inset / 2.0),
                (bottom_right.0 - inset, bottom_right.1 - inset / 2.0),
                bottom_left,
            ]
        }
        _ => turned(centre, edge, 0.0),
    };
    let placed = Placed {
        symbol: &symbol,
        corners,
    };
    let mut pixels = rendered(size, size, size, &[placed]);
    let origin = real(size) / 2.0 - edge / 2.0;
    match condition {
        Condition::Rounded(radius) => {
            rounded_finders(&mut pixels, size, (&symbol, origin), module, radius);
        }
        Condition::Blurred(sigma) => common::blurred(&mut pixels, size, size, sigma),
        Condition::Noise(amplitude) => {
            for pixel in &mut pixels {
                let shift = i32::try_from(seed.below(2 * u32::from(amplitude) + 1)).unwrap_or(0)
                    - i32::from(amplitude);
                *pixel = u8::try_from((i32::from(*pixel) + shift).clamp(0, 255)).unwrap_or(0);
            }
        }
        Condition::Salt(share) => {
            let count = whole(real(pixels.len()) * share);
            for _ in 0..count {
                let place = usize::try_from(seed.below(u32::try_from(pixels.len()).unwrap_or(1)))
                    .unwrap_or(0);
                pixels[place] = if seed.below(2) == 0 { 0 } else { 255 };
            }
        }
        Condition::Inverted => {
            for pixel in &mut pixels {
                *pixel = u8::MAX - *pixel;
            }
        }
        Condition::QuietZone(_) => {
            // Clutter -- dark blocks of a module's size -- everywhere beyond
            // the quiet zone kept.
            let cut = (common::QUIET_ZONE - quiet) * module;
            let inner_low = margin + cut;
            let inner_high = margin + edge - cut;
            for y in 0..size {
                for x in 0..size {
                    let (fx, fy) = (real(x), real(y));
                    let inside = (inner_low..inner_high).contains(&fx)
                        && (inner_low..inner_high).contains(&fy);
                    let block = (x / 3 + y / 3 * 7) % 5 == 0;
                    if !inside && block {
                        pixels[y * size + x] = 30;
                    }
                }
            }
        }
        _ => {}
    }
    (size, pixels)
}

/// Whether the point `(u, v)` lies in the square from `low` to `high` on
/// both axes with its corners rounded by `radius`.
fn in_rounded_square((u, v): (f64, f64), low: f64, high: f64, radius: f64) -> bool {
    let off = |at: f64| (low + radius - at).max(at - (high - radius)).max(0.0);
    (low..high).contains(&u)
        && (low..high).contains(&v)
        && off(u).powi(2) + off(v).powi(2) <= radius.powi(2)
}

/// The three finder patterns of the upright `symbol` -- its quiet zone's
/// corner at `origin` on both axes, `module` pixels a module -- drawn
/// again with their corners rounded by `radius` modules: the ring of
/// seven modules by `radius`, its inside of five by one less, the stone of
/// three in proportion; each pixel the mean of sixteen points, dark and
/// light as the symbol's own pixels are.
fn rounded_finders(
    pixels: &mut [u8],
    size: usize,
    (symbol, origin): (&Symbol, f64),
    module: f64,
    radius: f64,
) {
    let at = |column: f64, row: f64| {
        let x = whole(origin + (common::QUIET_ZONE + column) * module);
        let y = whole(origin + (common::QUIET_ZONE + row) * module);
        pixels[y * size + x]
    };
    // The stone's middle is dark, the quiet zone light.
    let (dark, light) = (f64::from(at(3.5, 3.5)), f64::from(at(-1.5, -1.5)));
    let last = real(symbol.side - 7);
    for (column, row) in [(0.0, 0.0), (last, 0.0), (0.0, last)] {
        let left = origin + (common::QUIET_ZONE + column) * module;
        let top = origin + (common::QUIET_ZONE + row) * module;
        let span = 7.0 * module;
        for y in whole(top.floor())..whole((top + span).ceil()) {
            for x in whole(left.floor())..whole((left + span).ceil()) {
                let mut share = 0.0;
                for sample in 0..16 {
                    let point = (
                        (real(x) + (real(sample % 4) + 0.5) / 4.0 - left) / module,
                        (real(y) + (real(sample / 4) + 0.5) / 4.0 - top) / module,
                    );
                    let ring = in_rounded_square(point, 0.0, 7.0, radius)
                        && !in_rounded_square(point, 1.0, 6.0, (radius - 1.0).max(0.0));
                    let stone = in_rounded_square(point, 2.0, 5.0, radius * 3.0 / 7.0);
                    if ring || stone {
                        share += 1.0 / 16.0;
                    }
                }
                let value = light + (dark - light) * share;
                pixels[y * size + x] = u8::try_from(whole(value.round())).unwrap_or(u8::MAX);
            }
        }
    }
}

/// Verifies: REQ-QR-10, REQ-QR-4. Technique: scenario, boundary. Oracle: specification.
#[test]
fn every_condition_reads_at_least_its_floor_and_no_symbol_reads_as_another_payload() {
    let symbols: Vec<(Vec<u8>, Symbol)> = VERSIONS
        .iter()
        .flat_map(|version| LEVELS.iter().map(|level| payload(*version, *level)))
        .collect();
    let mut seed = Seeded(0x00C0_FFEE);
    let mut table = String::from("condition\tread\twrong\tsymbols\n");
    let mut below = Vec::new();
    let mut wrong_total = 0;
    let recorded_margins = margins();
    let mut thinner = Vec::new();
    for (condition, floor) in FLOORS {
        let (mut read_count, mut wrong) = (0, 0);
        let Some((_, recorded)) = recorded_margins
            .iter()
            .find(|(name, _)| *name == condition.name())
        else {
            panic!("the margins have no row for {}", condition.name());
        };
        assert_eq!(
            recorded.len(),
            symbols.len(),
            "the margins of {} name every symbol",
            condition.name()
        );
        for (number, (expected, symbol)) in symbols.iter().enumerate() {
            let (size, pixels) = drawn(symbol, condition, &mut seed);
            let image = Grey::new(size, size, size, &pixels)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let codes = read(&image);
            for code in codes.iter().flatten() {
                if code.payload.bytes() == *expected {
                    read_count += 1;
                    let place = format!("{} symbol {}", condition.name(), number + 1);
                    let corrected = code.corrected_codewords;
                    match recorded[number] {
                        Some(margin) if corrected > margin => thinner.push(format!(
                            "{place}: {corrected} codewords corrected, more than the {margin} recorded"
                        )),
                        Some(margin) if corrected < margin => println!(
                            "margin {place}: {corrected} codewords corrected, fewer than the {margin} recorded: record it"
                        ),
                        Some(_) => {}
                        None => println!(
                            "margin {place}: {corrected} codewords corrected, where none is recorded: record it"
                        ),
                    }
                } else {
                    wrong += 1;
                }
            }
        }
        let _ = writeln!(
            table,
            "{}\t{read_count}\t{wrong}\t{}",
            condition.name(),
            symbols.len()
        );
        if read_count < floor {
            below.push(format!("{}: {read_count} < {floor}", condition.name()));
        }
        if read_count > floor {
            println!(
                "{}: {read_count} beats the floor {floor}: raise it",
                condition.name()
            );
        }
        wrong_total += wrong;
    }
    println!("{table}");
    assert_eq!(
        wrong_total, 0,
        "no symbol reads as another payload:\n{table}"
    );
    assert!(below.is_empty(), "below the floor: {below:?}\n{table}");
    assert!(
        thinner.is_empty(),
        "read with a thinner margin: {thinner:?}\n{table}"
    );
}

/// The margins the corpus's symbols are read with, from
/// `fixtures/corpus/margins.tsv`: for each condition by its name, the
/// codewords corrected reading each of the twenty symbols, `None` where
/// it is not read.
fn margins() -> Vec<(String, Vec<Option<usize>>)> {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/corpus/margins.tsv");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let Some((name, counts)) = line.split_once('\t') else {
                panic!("a row of the margins is a condition and its counts: {line}");
            };
            let counts = counts
                .split(' ')
                .map(|count| {
                    (count != "-").then(|| {
                        count.parse().unwrap_or_else(|_| {
                            panic!("a margin is a count of codewords or -, not {count}")
                        })
                    })
                })
                .collect();
            (name.to_owned(), counts)
        })
        .collect()
}

/// `pixels` of `width` by `height`, each side divided by `factor` by the
/// mean of each block: what a scaler hands on.
fn reduced(pixels: &[u8], width: usize, height: usize, factor: usize) -> (usize, usize, Vec<u8>) {
    let (narrow, short) = (width / factor, height / factor);
    let mut out = Vec::with_capacity(narrow * short);
    for y in 0..short {
        for x in 0..narrow {
            let mut sum = 0_u32;
            for dy in 0..factor {
                for dx in 0..factor {
                    sum += u32::from(pixels[(y * factor + dy) * width + x * factor + dx]);
                }
            }
            let count = u32::try_from(factor * factor).unwrap_or(1);
            out.push(u8::try_from(sum / count).unwrap_or(u8::MAX));
        }
    }
    (narrow, short, out)
}

/// Verifies: REQ-QR-10, REQ-QR-7. Technique: scenario. Oracle: specification.
#[test]
fn a_code_held_up_in_a_4k_frame_reads_at_full_size_and_reduced_to_1920() {
    // A version 7 code at nine pixels a module, about the share of a
    // frame a code held a forearm's length from a 4K camera takes, pasted
    // into a frame of a light wall; and the same frame halved a side, to
    // 1920 by 1080, as the Camera reads it (measurement 0331).
    // The time of each read is said for the measurement; what is asserted
    // is that both read the code, and that a frame of nothing reads none.
    let (payload, symbol) = payload(7, ErrorCorrectionLevel::Medium);
    let (size, code) = common::upright(&symbol, 9);
    let (width, height) = (3840, 2160);
    let mut frame = vec![200_u8; width * height];
    let (left, top) = (1700, 700);
    for y in 0..size {
        frame[(top + y) * width + left..(top + y) * width + left + size]
            .copy_from_slice(&code[y * size..(y + 1) * size]);
    }
    let timed = |width: usize, height: usize, pixels: &[u8]| {
        let image = Grey::new(width, height, width, pixels)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let start = std::time::Instant::now();
        let codes = read(&image);
        let took = start.elapsed();
        let read: Vec<Vec<u8>> = codes
            .iter()
            .flatten()
            .map(|code| code.payload.bytes())
            .collect();
        (read, took)
    };
    let (full, full_time) = timed(width, height, &frame);
    let (narrow, short, small) = reduced(&frame, width, height, 2);
    let (reduced_read, reduced_time) = timed(narrow, short, &small);
    let empty = vec![200_u8; width * height];
    let (nothing, nothing_time) = timed(width, height, &empty);
    let (nothing_reduced, nothing_reduced_time) = timed(narrow, short, &empty[..narrow * short]);
    println!(
        "4K with a code: {full_time:?}; 1920 by 1080: {reduced_time:?}; 4K of nothing: {nothing_time:?}; 1920 by 1080 of nothing: {nothing_reduced_time:?}"
    );
    assert_eq!(full, std::slice::from_ref(&payload));
    assert_eq!(reduced_read, [payload]);
    assert_eq!(nothing, Vec::<Vec<u8>>::new());
    assert_eq!(nothing_reduced, Vec::<Vec<u8>>::new());
}

/// `pixels` of `width` by `height`, each pixel made `factor` by `factor`.
fn enlarged(pixels: &[u8], width: usize, height: usize, factor: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(width * height * factor * factor);
    for y in 0..height * factor {
        for x in 0..width * factor {
            out.push(pixels[(y / factor) * width + x / factor]);
        }
    }
    out
}

/// Verifies: REQ-QR-10, REQ-QR-7. Technique: scenario, measurement.
/// Oracle: specification (the encoder's input).
#[test]
fn codes_in_a_1080p_frame_read_at_full_size_and_reduced_to_1280() {
    // The corpus's symbols at the module sizes a 1080p camera sees a code
    // held up at, each pasted into a frame of 1920 by 1080 and read at
    // full size and reduced to 1280 by 720 by the mean of each area --
    // three halves a side, as a scaler takes it --: the measurement the
    // Camera's bound on the side it reads is set from (measurement 0331:
    // reduced, three of the twenty codes of three pixels a module are
    // lost, so a 1080p frame is read whole). Said, not asserted, but that the
    // full frames read at least their floors and that no symbol reads as
    // another payload.
    // Pixels a module at 1080p, and how many of the twenty read in full.
    const MODULES: [(f64, usize); 3] = [(3.0, 20), (3.5, 20), (4.5, 20)];
    let symbols: Vec<(Vec<u8>, Symbol)> = VERSIONS
        .iter()
        .flat_map(|version| LEVELS.iter().map(|level| payload(*version, *level)))
        .collect();
    let (width, height) = (1920, 1080);
    let mut seed = Seeded(0x0010_80AA);
    let mut table = String::from("pixels a module\t1920 by 1080\t1280 by 720\twrong\tsymbols\n");
    let mut below = Vec::new();
    let mut wrong = 0;
    for (module, floor) in MODULES {
        let (mut full_count, mut reduced_count) = (0, 0);
        for (expected, symbol) in &symbols {
            let (size, code) = drawn(symbol, Condition::Scaled(module), &mut seed);
            let mut frame = vec![200_u8; width * height];
            let (left, top) = ((width - size) / 2, (height - size) / 2);
            for y in 0..size {
                frame[(top + y) * width + left..(top + y) * width + left + size]
                    .copy_from_slice(&code[y * size..(y + 1) * size]);
            }
            let (narrow, short, small) = reduced(
                &enlarged(&frame, width, height, 2),
                2 * width,
                2 * height,
                3,
            );
            for (count, (w, h, pixels)) in [
                (&mut full_count, (width, height, &frame)),
                (&mut reduced_count, (narrow, short, &small)),
            ] {
                let image = Grey::new(w, h, w, pixels)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                for code in read(&image).iter().flatten() {
                    if code.payload.bytes() == *expected {
                        *count += 1;
                    } else {
                        wrong += 1;
                    }
                }
            }
        }
        let _ = writeln!(
            table,
            "{module}\t{full_count}\t{reduced_count}\t{wrong}\t{}",
            symbols.len()
        );
        if full_count < floor {
            below.push(format!("{module} px: {full_count} < {floor}"));
        }
    }
    println!("{table}");
    assert_eq!(wrong, 0, "no symbol reads as another payload:\n{table}");
    assert!(below.is_empty(), "below the floor: {below:?}\n{table}");
}

/// Verifies: REQ-QR-7. Technique: scenario, measurement. Oracle:
/// invariant (finder patterns with no symbol between them read as none).
#[test]
fn a_4k_frame_of_finder_patterns_on_a_checkerboard_reads_none_within_its_bound() {
    // The frame of archreview-r31's strand Q2, M4, its slowest: 32 finder
    // patterns of 48 pixels a module, 480 pixels apart in four rows of eight,
    // each with a light margin of a module, on a checkerboard of two-pixel
    // cells over a 4K frame -- every corner with neighbours along both axes,
    // 160 groupings before the search was bounded a reading. And the same
    // drawn at half the size in a frame of 1920 by 1080, as large as the
    // Camera reads. Their read times are said for measurement 0331;
    // asserted, that no payload is read from either.
    for (width, height, scale) in [(3840, 2160, 2), (1920, 1080, 1)] {
        let frame = lattice(width, height, scale);
        let image = Grey::new(width, height, width, &frame)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let start = std::time::Instant::now();
        let codes = read(&image);
        let took = start.elapsed();
        println!(
            "{width} by {height} lattice of 32 finder patterns: {took:?}, {} symbols, {} read",
            codes.len(),
            codes.iter().flatten().count()
        );
        assert_eq!(codes.iter().flatten().count(), 0, "{codes:?}");
    }
}

/// A frame of `width` by `height` of 32 finder patterns of 24 times
/// `scale` pixels a module, 240 times `scale` apart, on a checkerboard of
/// cells of `scale` pixels.
fn lattice(width: usize, height: usize, scale: usize) -> Vec<u8> {
    let (module, spacing, offset) = (24 * scale, 240 * scale, 36 * scale);
    let finder = |x: usize, y: usize| {
        let (cell_x, cell_y) = (x.checked_sub(offset)?, y.checked_sub(offset)?);
        let (column, row) = (cell_x / spacing, cell_y / spacing);
        if column >= 8 || row >= 4 {
            return None;
        }
        // In module units from the margin's corner: the margin is module
        // 0 and 8, the pattern modules 1 to 7.
        let (u, v) = ((cell_x % spacing) / module, (cell_y % spacing) / module);
        if u > 8 || v > 8 {
            return None;
        }
        let (u, v) = (u.wrapping_sub(1), v.wrapping_sub(1));
        let inside = u < 7 && v < 7;
        let ring = u == 0 || u == 6 || v == 0 || v == 6;
        let stone = (2..=4).contains(&u) && (2..=4).contains(&v);
        Some(inside && (ring || stone))
    };
    let mut frame = Vec::with_capacity(width * height);
    for y in 0..height {
        for x in 0..width {
            let dark = finder(x, y).unwrap_or((x / scale + y / scale).is_multiple_of(2));
            frame.push(if dark { 20 } else { 230 });
        }
    }
    frame
}
