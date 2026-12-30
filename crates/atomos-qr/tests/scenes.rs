// SPDX-License-Identifier: Apache-2.0

//! Symbols as a camera sees them: turned, seen at an angle, damaged, two in
//! one frame, in a frame whose rows carry padding -- and frames with no
//! symbol at all. The requirement: the Camera finds every symbol in its
//! viewfinder however it is held, each once, reads one that Reed-Solomon
//! can mend, says why one it cannot was not read, and finds nothing in a
//! frame without a symbol.

mod common;

use atomos_qr::{
    Error, ErrorCorrectionLevel, Grey, Part, Refused, Segment, data_codewords, encode, read,
};
use atomos_syscall_process::random::Seeded;
use proptest::prelude::{Just, Strategy, any, prop_assert, prop_assert_eq, prop_oneof, proptest};
use proptest::sample;
use proptest::test_runner::TestCaseError;

use common::{Placed, Symbol, real, rendered, sharp, turned, upright, whole};

/// Every code read from `pixels`, `width` by `height` at `stride`.
fn read_frame(
    width: usize,
    height: usize,
    stride: usize,
    pixels: &[u8],
) -> Vec<Result<atomos_qr::Code, Error>> {
    let image = Grey::new(width, height, stride, pixels)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    read(&image)
}

/// The payloads read, a failure as its message.
fn payloads(codes: &[Result<atomos_qr::Code, Error>]) -> Vec<Result<Vec<u8>, String>> {
    codes
        .iter()
        .map(|code| {
            code.as_ref()
                .map(|code| code.payload.bytes())
                .map_err(|error| atomos_error::said(error))
        })
        .collect()
}

/// Verifies: REQ-QR-4. Technique: scenario. Oracle: specification.
#[test]
fn a_symbol_turned_by_any_angle_reads() {
    let symbol = Symbol::fixture("version-02-quartile-alphanumeric");
    for degrees in [0.0, 30.0, 90.0, 135.0, 200.0, 315.0] {
        let placed = Placed {
            symbol: &symbol,
            corners: turned((150.0, 150.0), 140.0, degrees),
        };
        let pixels = rendered(300, 300, 300, &[placed]);
        let codes = read_frame(300, 300, 300, &pixels);
        assert_eq!(
            payloads(&codes),
            [Ok(b"HELLO WORLD $%*+-./:".to_vec())],
            "turned by {degrees} degrees"
        );
    }
}

/// Verifies: REQ-QR-4. Technique: scenario. Oracle: specification.
#[test]
fn a_symbol_seen_at_an_angle_reads() {
    // A version 7 symbol, its far side narrower and lower: a phone held
    // below a poster.
    let symbol = Symbol::fixture("version-07-high-byte");
    let placed = Placed {
        symbol: &symbol,
        corners: [(40.0, 30.0), (330.0, 60.0), (310.0, 300.0), (60.0, 350.0)],
    };
    let pixels = rendered(380, 380, 380, &[placed]);
    let codes = read_frame(380, 380, 380, &pixels);
    assert_eq!(
        payloads(&codes),
        [Ok(b"https://atomos.example/camera?code=7".to_vec())]
    );
}

/// Verifies: REQ-QR-4. Technique: scenario. Oracle: specification.
#[test]
fn a_damaged_symbol_is_mended_by_reed_solomon() {
    // A blot of ten by ten modules over the data of a version 7 symbol at
    // level H, which corrects 13 of each block's 39 or 40 codewords.
    let symbol = Symbol::fixture("version-07-high-byte").damaged(20..30, 30..40);
    let (size, pixels) = upright(&symbol, 3);
    let codes = read_frame(size, size, size, &pixels);
    assert_eq!(
        payloads(&codes),
        [Ok(b"https://atomos.example/camera?code=7".to_vec())]
    );
}

/// Verifies: REQ-QR-4. Technique: scenario, partition (the copy around
/// the top left pattern covered dark, as by a finger, and light, as by a
/// sticker; the other copy covered). Oracle: specification (ISO/IEC
/// 18004:2015 7.9: the format information in two copies).
#[test]
fn a_symbol_with_one_copy_of_its_format_covered_reads() {
    let symbol = Symbol::fixture("version-02-quartile-alphanumeric");
    let last = symbol.side - 1;
    // The copy around the top left pattern: row 8 and column 8 up to
    // module 8, the timing patterns' module 6 left out (section 7.9.1);
    // the other: row 8 from the right, column 8 from the bottom.
    let around: Vec<(usize, usize)> = (0..9)
        .filter(|place| *place != 6)
        .flat_map(|place| [(8, place), (place, 8)])
        .collect();
    let split: Vec<(usize, usize)> = (0..8)
        .flat_map(|place| [(8, last - place), (last - place, 8)])
        .collect();
    for (copy, places) in [("top left", &around), ("split", &split)] {
        for dark in [true, false] {
            let mut covered = symbol.clone();
            for (row, column) in places {
                covered.rows[*row][*column] = dark;
            }
            let (size, pixels) = upright(&covered, 3);
            assert_eq!(
                payloads(&read_frame(size, size, size, &pixels)),
                [Ok(b"HELLO WORLD $%*+-./:".to_vec())],
                "the {copy} copy covered {}",
                if dark { "dark" } else { "light" }
            );
        }
    }
}

/// Verifies: REQ-QR-4. Technique: scenario. Oracle: specification.
#[test]
fn a_symbol_damaged_past_its_correction_is_found_and_said_unreadable() {
    // Half the data of a version 1 symbol at level L, which corrects three
    // of its 26 codewords, inverted; the finder and timing patterns and
    // the format information are whole.
    let symbol = Symbol::fixture("version-01-low-byte").damaged(9..21, 9..21);
    let (size, pixels) = upright(&symbol, 3);
    let codes = read_frame(size, size, size, &pixels);
    assert_eq!(codes, [Err(Error::Uncorrectable)]);
}

/// Verifies: REQ-QR-4. Technique: scenario. Oracle: specification.
#[test]
fn two_symbols_in_one_frame_are_both_read_in_the_order_of_their_rows() {
    let lower = Symbol::fixture("version-01-low-byte");
    let upper = Symbol::fixture("version-01-medium-numeric");
    // Four pixels a module, the lower one further right.
    let pixels = rendered(
        300,
        220,
        300,
        &[
            Placed {
                symbol: &lower,
                corners: [(160.0, 80.0), (276.0, 80.0), (276.0, 196.0), (160.0, 196.0)],
            },
            Placed {
                symbol: &upper,
                corners: [(10.0, 10.0), (126.0, 10.0), (126.0, 126.0), (10.0, 126.0)],
            },
        ],
    );
    let codes = read_frame(300, 220, 300, &pixels);
    assert_eq!(
        payloads(&codes),
        [Ok(b"01234567".to_vec()), Ok(b"atomos".to_vec())]
    );
}

/// Verifies: REQ-QR-4. Technique: scenario. Oracle: specification.
#[test]
fn no_more_than_eight_symbols_are_read_from_one_frame() {
    // Nine symbols in three rows of three, four pixels a module, each row
    // set 40 pixels further right than the one above: no symbol's finder
    // pattern lies along another's axis as far as its own do.
    let symbol = Symbol::fixture("version-01-low-byte");
    let placed: Vec<Placed<'_>> = (0..9)
        .map(|index| {
            let row = f64::from(index / 3);
            let (left, top) = (f64::from(index % 3) * 125.0 + row * 40.0, row * 125.0);
            Placed {
                symbol: &symbol,
                corners: [
                    (left, top),
                    (left + 116.0, top),
                    (left + 116.0, top + 116.0),
                    (left, top + 116.0),
                ],
            }
        })
        .collect();
    let pixels = rendered(450, 380, 450, &placed);
    let codes = read_frame(450, 380, 450, &pixels);
    assert_eq!(payloads(&codes), vec![Ok(b"atomos".to_vec()); 8]);
}

/// Verifies: REQ-QR-4. Technique: scenario. Oracle: specification.
#[test]
fn a_frame_whose_rows_are_padded_reads_the_same() {
    // Every row followed by 13 bytes of black padding, which is no pixel.
    let symbol = Symbol::fixture("version-01-low-byte");
    let corners = [(0.0, 0.0), (116.0, 0.0), (116.0, 116.0), (0.0, 116.0)];
    let pixels = rendered(
        116,
        116,
        129,
        &[Placed {
            symbol: &symbol,
            corners,
        }],
    );
    let codes = read_frame(116, 116, 129, &pixels);
    assert_eq!(payloads(&codes), [Ok(b"atomos".to_vec())]);
}

/// Verifies: REQ-QR-4. Technique: scenario. Oracle: specification.
#[test]
fn a_flat_frame_holds_no_code() {
    assert_eq!(read_frame(64, 48, 64, &[128; 64 * 48]), []);
    assert_eq!(read_frame(1, 1, 1, &[0]), [], "a single pixel");
}

/// Verifies: REQ-QR-4. Technique: scenario. Oracle: specification.
#[test]
fn a_frame_of_noise_holds_no_code_read() {
    // Bytes of the workspace's one seeded stream: deterministic noise.
    let mut stream = Seeded::new(0x2545_F491);
    let pixels: Vec<u8> = (0..200 * 150)
        .map(|_| stream.draw().to_be_bytes()[0])
        .collect();
    let codes = read_frame(200, 150, 200, &pixels);
    assert!(
        !codes.iter().any(Result::is_ok),
        "nothing reads from noise: {codes:?}"
    );
    assert!(codes.len() <= 8);
}

/// Verifies: REQ-QR-4. Technique: scenario. Oracle: specification.
#[test]
fn a_frame_the_camera_cannot_describe_is_refused_before_it_is_read() {
    assert_eq!(
        Grey::new(0, 10, 0, &[]).err(),
        Some(Refused::Empty {
            width: 0,
            height: 10
        })
    );
    assert!(matches!(
        Grey::new(10, 10, 9, &[0; 100]),
        Err(Refused::StrideShorterThanRow { .. })
    ));
    assert!(matches!(
        Grey::new(10, 10, 10, &[0; 99]),
        Err(Refused::ShortPixels {
            needed: 100,
            given: 99,
            ..
        })
    ));
    let refused = Grey::new(10, 10, 10, &[0; 99])
        .err()
        .map(|error| error.to_string());
    assert_eq!(
        refused.as_deref(),
        Some("10 rows of 10 pixels at a stride of 10 bytes need 100 bytes, and 99 were given")
    );
}

/// The symbols of a sheet of `rows` by `columns` codes of `version`, each
/// its own payload, written by the crate's encoder: the payloads, in the
/// order of the sheet's rows, and the sheet's image, `module` pixels a
/// module, every symbol inside its own quiet zone of four modules.
fn sheet(
    version: u8,
    rows: usize,
    columns: usize,
    module: f64,
) -> (Vec<Vec<u8>>, usize, usize, Vec<u8>) {
    let side = 17 + 4 * usize::from(version);
    let mut payloads = Vec::new();
    let mut symbols = Vec::new();
    for row in 0..rows {
        for column in 0..columns {
            let mut payload = format!("SHEET {row} {column}").into_bytes();
            // Padded until the symbol is the version asked for.
            let written = loop {
                let symbol = encode(
                    &[Segment::bytes(&payload)],
                    ErrorCorrectionLevel::Medium,
                    None,
                )
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                if symbol.side() >= side {
                    break symbol;
                }
                payload.push(b'.');
            };
            assert_eq!(written.side(), side, "version {version}");
            payloads.push(payload);
            symbols.push(Symbol::of(&written));
        }
    }
    let pitch = (real(side) + 8.0) * module;
    let (width, height) = (
        whole((pitch * real(columns)).ceil()),
        whole((pitch * real(rows)).ceil()),
    );
    let placed: Vec<Placed<'_>> = symbols
        .iter()
        .enumerate()
        .map(|(index, symbol)| {
            let (left, top) = (real(index % columns) * pitch, real(index / columns) * pitch);
            Placed {
                symbol,
                corners: [
                    (left, top),
                    (left + pitch, top),
                    (left + pitch, top + pitch),
                    (left, top + pitch),
                ],
            }
        })
        .collect();
    let pixels = rendered(width, height, width, &placed);
    (payloads, width, height, pixels)
}

/// Verifies: REQ-QR-4. Technique: scenario, boundary. Oracle: specification.
#[test]
fn every_symbol_of_a_sheet_side_by_side_is_read_up_to_eight() {
    // Codes side by side, each in its quiet zone of four modules: a group
    // across two of them is as square as a true one, and takes none of
    // their patterns, since its grid holds no format (archreview-r42 A:
    // 1 of 4, 0 of 9 and 0 of 16 version-1 codes read before).
    for (version, rows, columns) in [
        (1, 2, 2),
        (1, 3, 3),
        (1, 4, 4),
        (10, 2, 2),
        (10, 3, 3),
        (10, 4, 4),
    ] {
        let (written, width, height, pixels) = sheet(version, rows, columns, 3.0);
        let codes = read_frame(width, height, width, &pixels);
        let read: Vec<Vec<u8>> = codes
            .iter()
            .filter_map(|code| code.as_ref().ok())
            .map(|code| code.payload.bytes())
            .collect();
        let expected = written.len().min(8);
        assert_eq!(
            read.len(),
            expected,
            "version {version}, {rows} by {columns}: {:?}",
            payloads(&codes)
        );
        assert!(
            read.iter().all(|payload| written.contains(payload)),
            "every payload read is one written"
        );
        let mut distinct = read.clone();
        distinct.sort();
        distinct.dedup();
        assert_eq!(distinct.len(), read.len(), "each symbol read once");
    }
}

/// Verifies: REQ-QR-8. Technique: scenario. Oracle: specification.
#[test]
fn a_symbol_light_on_dark_is_read_and_said_inverted() {
    let symbol = Symbol::fixture("version-02-quartile-alphanumeric");
    let (size, pixels) = upright(&symbol, 3);
    let negative: Vec<u8> = pixels.iter().map(|pixel| u8::MAX - pixel).collect();
    let codes = read_frame(size, size, size, &negative);
    let code = codes
        .first()
        .and_then(|code| code.as_ref().ok())
        .expect("the negative read");
    assert_eq!(code.payload.bytes(), b"HELLO WORLD $%*+-./:");
    assert!(code.inverted);
    // Dark on light, the same symbol is not said inverted.
    let codes = read_frame(size, size, size, &pixels);
    assert_eq!(
        codes
            .first()
            .and_then(|code| code.as_ref().ok())
            .map(|code| code.inverted),
        Some(false)
    );
}

/// Verifies: REQ-QR-6. Technique: scenario. Oracle: specification.
#[test]
fn a_part_of_a_structured_message_is_read_with_its_header() {
    let part = Part {
        index: 1,
        total: 3,
        parity: 0x5A,
    };
    let segments = [
        Segment::part(part).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        Segment::bytes(b"the second of three"),
    ];
    let written = encode(&segments, ErrorCorrectionLevel::Low, None)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (size, pixels) = upright(&Symbol::of(&written), 3);
    let codes = read_frame(size, size, size, &pixels);
    let code = codes
        .first()
        .and_then(|code| code.as_ref().ok())
        .expect("the part read");
    assert_eq!(code.part, Some(part));
    assert_eq!(code.payload.bytes(), b"the second of three");
}

/// Verifies: REQ-QR-3. Technique: partition. Oracle: specification.
#[test]
fn a_symbol_read_through_damage_says_the_codewords_it_corrected() {
    // The damaged symbol of the test above, against its clean self: the
    // clean one spends nothing, the damaged one some of its margin.
    let clean = Symbol::fixture("version-07-high-byte");
    let (size, pixels) = upright(&clean, 3);
    let codes = read_frame(size, size, size, &pixels);
    let margin = |codes: &[Result<atomos_qr::Code, Error>]| {
        codes
            .first()
            .and_then(|code| code.as_ref().ok())
            .map(|code| code.corrected_codewords)
    };
    assert_eq!(margin(&codes), Some(0));
    let (size, pixels) = upright(&clean.damaged(20..30, 30..40), 3);
    let codes = read_frame(size, size, size, &pixels);
    assert!(
        margin(&codes).is_some_and(|corrected| corrected > 0),
        "{codes:?}"
    );
}

/// The levels.
const LEVELS: [ErrorCorrectionLevel; 4] = [
    ErrorCorrectionLevel::Low,
    ErrorCorrectionLevel::Medium,
    ErrorCorrectionLevel::Quartile,
    ErrorCorrectionLevel::High,
];

/// What a symbol is written of: its version, level and mask, where among
/// the lengths the version holds its payload's lies, and the seed its
/// bytes are drawn from.
type Written = (u8, ErrorCorrectionLevel, u8, sample::Index, u64);

/// Any symbol: of every version, level and mask.
fn any_symbol() -> impl Strategy<Value = Written> {
    (
        1..=40_u8,
        sample::select(LEVELS.to_vec()),
        0..8_u8,
        any::<sample::Index>(),
        any::<u64>(),
    )
}

/// The most bytes one byte segment of `version` holds at `level` (ISO/IEC
/// 18004:2015 table 3: a count of eight bits to version 9, of sixteen
/// from version 10).
fn bytes_held(version: u8, level: ErrorCorrectionLevel) -> usize {
    let count = if version < 10 { 8 } else { 16 };
    data_codewords(version, level).map_or(0, |codewords| (codewords * 8 - 4 - count) / 8)
}

/// The symbol `written` asks for, with its payload: as many bytes as make
/// its version the least that holds them.
fn written(
    (version, level, mask, length, seed): Written,
) -> Result<(Vec<u8>, Symbol), TestCaseError> {
    let least = if version == 1 {
        1
    } else {
        bytes_held(version - 1, level) + 1
    };
    let count = least + length.index(bytes_held(version, level) - least + 1);
    let (payload, symbol) = of_bytes(count, seed, level, mask)
        .map_err(|refused| TestCaseError::fail(atomos_error::said(&refused)))?;
    prop_assert_eq!(symbol.version(), version, "the least version that holds it");
    Ok((payload, Symbol::of(&symbol)))
}

/// A symbol at `level` and `mask` of `count` bytes, each drawn from the
/// workspace's one seeded stream begun at `seed`, and its payload.
fn of_bytes(
    count: usize,
    seed: u64,
    level: ErrorCorrectionLevel,
    mask: u8,
) -> Result<(Vec<u8>, atomos_qr::Symbol), atomos_qr::Unencodable> {
    let mut stream = Seeded::new(seed);
    let payload: Vec<u8> = (0..count).map(|_| stream.draw().to_be_bytes()[0]).collect();
    let symbol = encode(&[Segment::bytes(&payload)], level, Some(mask))?;
    Ok((payload, symbol))
}

/// A margin of a frame, in modules: none -- the symbol at the frame's
/// edge -- or from four, its quiet zone, to eight.
fn frame_margin() -> impl Strategy<Value = usize> {
    prop_oneof![Just(0), 4..=8_usize]
}

/// Where a symbol of `side` modules is placed with its top left module's
/// outer corner at `(left, top)` pixels, `module` pixels a module, turned
/// clockwise by `quarters` quarter turns: the corners of its quiet zone,
/// clockwise from the symbol's top left, some of them beyond the frame.
fn square(
    side: usize,
    (left, top): (usize, usize),
    module: usize,
    quarters: usize,
) -> [(f64, f64); 4] {
    let (first, last) = (
        (
            real(left) - 4.0 * real(module),
            real(top) - 4.0 * real(module),
        ),
        (
            real(left + side * module) + 4.0 * real(module),
            real(top + side * module) + 4.0 * real(module),
        ),
    );
    let mut corners = [first, (last.0, first.1), last, (first.0, last.1)];
    corners.rotate_left(quarters);
    corners
}

/// The payloads read, a failure as its message, in order.
fn read_sorted(codes: &[Result<atomos_qr::Code, Error>]) -> Vec<Result<Vec<u8>, String>> {
    let mut read = payloads(codes);
    read.sort();
    read
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-QR-4. Technique: property. Oracle: specification (a
    /// symbol's modules are its own: the finder-like shapes of its data
    /// join no other group; found by the kept case of
    /// `tests/round_trip.rs`, version 36 at level H).
    #[test]
    fn a_symbol_of_any_version_level_and_mask_is_found_once_turned_by_quarters_and_at_the_frame_s_edge(
        symbol in any_symbol(),
        quarters in 0..4_usize,
        module in 2..=4_usize,
        [left, top, right, bottom] in [frame_margin(), frame_margin(), frame_margin(), frame_margin()],
    ) {
        let (payload, symbol) = written(symbol)?;
        let (width, height) = (
            (left + symbol.side + right) * module,
            (top + symbol.side + bottom) * module,
        );
        let corners = square(symbol.side, (left * module, top * module), module, quarters);
        let pixels = sharp(width, height, &[Placed { symbol: &symbol, corners }]);
        prop_assert_eq!(payloads(&read_frame(width, height, width, &pixels)), [Ok(payload)]);
    }

    /// Verifies: REQ-QR-4. Technique: property. Oracle: specification (two
    /// symbols side by side, their quiet zones of four modules or more
    /// between them, are two).
    #[test]
    fn two_symbols_side_by_side_are_found_as_two_and_both_read_turned_by_quarters_and_at_the_frame_s_edge(
        symbols in (any_symbol(), any_symbol()),
        quarters in (0..4_usize, 0..4_usize),
        module in 2..=4_usize,
        across in any::<bool>(),
        gap in 4..=8_usize,
        [left, top, right, bottom] in [frame_margin(), frame_margin(), frame_margin(), frame_margin()],
    ) {
        let ((first_payload, first), (second_payload, second)) = (written(symbols.0)?, written(symbols.1)?);
        let (a, b) = (first.side, second.side);
        let (width, height, second_place) = if across {
            (left + a + gap + b + right, top + a.max(b) + bottom, (left + a + gap, top))
        } else {
            (left + a.max(b) + right, top + a + gap + b + bottom, (left, top + a + gap))
        };
        let (width, height) = (width * module, height * module);
        let placed = [
            Placed { symbol: &first, corners: square(a, (left * module, top * module), module, quarters.0) },
            Placed {
                symbol: &second,
                corners: square(b, (second_place.0 * module, second_place.1 * module), module, quarters.1),
            },
        ];
        let pixels = sharp(width, height, &placed);
        let mut expected = vec![Ok(first_payload), Ok(second_payload)];
        expected.sort();
        prop_assert_eq!(read_sorted(&read_frame(width, height, width, &pixels)), expected);
    }

}

proptest! {
    // Each case draws and reads a frame of up to 1.4 million pixels, four
    // times where a symbol does not read: 256 cases take three minutes
    // unoptimised, 64 about 45 seconds.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

    /// Verifies: REQ-QR-4. Technique: property. Oracle: specification (a
    /// symbol's modules are its own). Turned by any angle a symbol is not
    /// always read -- measurement 0331's floors --, and where one is not,
    /// a group of the finder-like shapes of its data, or of its patterns
    /// and such shapes, may be said beside it as not read (REQ-QR-4); a
    /// symbol read is one written, once, and where both are read nothing
    /// else is found.
    #[test]
    fn two_symbols_turned_by_any_angle_are_read_as_their_own_and_where_both_are_read_as_two(
        symbols in (any_symbol(), any_symbol()),
        tenths in (0..3600_u16, 0..3600_u16),
    ) {
        let ((first_payload, first), (second_payload, second)) = (written(symbols.0)?, written(symbols.1)?);
        let (width, height, pixels) = beside_each_other([&first, &second], tenths);
        let codes = read_frame(width, height, width, &pixels);
        // Each payload read takes one of the two written, so that none is
        // read twice where both were written alike.
        let mut unread = vec![first_payload, second_payload];
        for code in codes.iter().flatten() {
            let payload = code.payload.bytes();
            let place = unread.iter().position(|written| *written == payload);
            prop_assert!(place.is_some(), "a payload read is one written, once: {:?}", payloads(&codes));
            if let Some(place) = place {
                unread.swap_remove(place);
            }
        }
        if unread.is_empty() {
            prop_assert_eq!(codes.len(), 2, "{:?}", payloads(&codes));
        }
    }
}

/// A frame of two symbols, three pixels a module, each in its quiet zone,
/// turned clockwise by its tenths of a degree, centred three quarters of
/// its side from the frame's edges: turned by any angle neither reaches
/// the other's quiet zone. Its width, its height and its pixels, each
/// sampled once ([`sharp`]).
fn beside_each_other(symbols: [&Symbol; 2], tenths: (u16, u16)) -> (usize, usize, Vec<u8>) {
    let [first, second] = symbols;
    let (a, b) = (real(first.side + 8) * 3.0, real(second.side + 8) * 3.0);
    let (width, height) = (whole((a + b) * 1.5), whole(a.max(b) * 1.5));
    let middle = real(height) / 2.0;
    let placed = [
        Placed {
            symbol: first,
            corners: turned((a * 0.75, middle), a, f64::from(tenths.0) / 10.0),
        },
        Placed {
            symbol: second,
            corners: turned(
                (real(width) - b * 0.75, middle),
                b,
                f64::from(tenths.1) / 10.0,
            ),
        },
    ];
    (width, height, sharp(width, height, &placed))
}

/// Verifies: REQ-QR-4. Technique: scenario. Oracle: specification (of
/// the groups said not read, the one whose function patterns the image
/// holds best first).
#[test]
fn two_symbols_not_read_are_each_said_and_no_group_across_them() {
    // Version 22 at level Q turned by 27.6 degrees and version 3 at level
    // H by 237.4, three pixels a module, sampled once a pixel: neither
    // reads. Taken in the order of the scan, a group of one of the second
    // symbol's patterns and two of the first's -- its function patterns
    // no better than chance -- was said, as a version mismatch, and took
    // patterns of both; said by how well the image holds their function
    // patterns, the two true groups are (0.69 and 0.45 of the most, the
    // mixed one -0.005). The second symbol's payload is drawn from the
    // workspace's one seeded stream since 2026-12-29 (roadmap M3.248), and
    // its seed was found again: the first from the old seed upwards at
    // which neither symbol reads, as the scene asks (the figures above are
    // the old payload's).
    let symbol = |count, seed, level, mask| {
        of_bytes(count, seed, level, mask).map_or_else(
            |refused| panic!("{}", atomos_error::said(&refused)),
            |(_, written)| Symbol::of(&written),
        )
    };
    let first = symbol(
        510,
        1_857_859_214_518_127_722,
        ErrorCorrectionLevel::Quartile,
        4,
    );
    let second = symbol(16, 7_856_892_269_419_940_591, ErrorCorrectionLevel::High, 2);
    assert_eq!((first.side, second.side), (105, 29), "versions 22 and 3");
    let (width, height, pixels) = beside_each_other([&first, &second], (276, 2374));
    assert_eq!(
        read_frame(width, height, width, &pixels),
        [Err(Error::Uncorrectable), Err(Error::Uncorrectable)]
    );
}

/// Verifies: REQ-QR-4. Technique: scenario (a code printed inside
/// another, as "double" codes are -- the photograph
/// `zxing/qrcode-2/16.png` is one --, turned by quarters). Oracle:
/// specification (a symbol that reads is one, wherever it lies; the
/// outer one reads through its error correction).
#[test]
fn a_symbol_printed_inside_another_is_read_with_it() {
    let symbol = |count, seed, level| {
        of_bytes(count, seed, level, 3).map_or_else(
            |refused| panic!("{}", atomos_error::said(&refused)),
            |(payload, written)| (payload, Symbol::of(&written)),
        )
    };
    let (outer_payload, outer) = symbol(120, 3, ErrorCorrectionLevel::High);
    let (inner_payload, inner) = symbol(10, 5, ErrorCorrectionLevel::Medium);
    let (outer_module, inner_module) = (4, 2);
    let side = (outer.side + 8) * outer_module;
    let offset = (side - (inner.side + 8) * inner_module) / 2 + 4 * inner_module;
    let mut expected = vec![Ok(outer_payload), Ok(inner_payload)];
    expected.sort();
    for quarters in 0..4 {
        // The inner symbol first: where both are drawn, it is on top.
        let placed = [
            Placed {
                symbol: &inner,
                corners: square(inner.side, (offset, offset), inner_module, quarters),
            },
            Placed {
                symbol: &outer,
                corners: square(
                    outer.side,
                    (4 * outer_module, 4 * outer_module),
                    outer_module,
                    quarters,
                ),
            },
        ];
        let pixels = sharp(side, side, &placed);
        assert_eq!(
            read_sorted(&read_frame(side, side, side, &pixels)),
            expected,
            "turned by {quarters} quarters"
        );
    }
}

/// Verifies: REQ-QR-4. Technique: scenario (the outer one of a code
/// printed inside another damaged past its correction, turned by
/// quarters). Oracle: specification (REQ-QR-4: no symbol is said not read
/// whose modules cover a finder pattern of a symbol found -- the rule's
/// consequence, accepted by the coordinator on 2026-12-26).
#[test]
fn an_outer_code_not_read_around_an_inner_one_read_is_not_said() {
    let symbol = |count, seed, level| {
        of_bytes(count, seed, level, 3).map_or_else(
            |refused| panic!("{}", atomos_error::said(&refused)),
            |(payload, written)| (payload, Symbol::of(&written)),
        )
    };
    let (_, written) = symbol(120, 3, ErrorCorrectionLevel::High);
    let (inner_payload, inner) = symbol(10, 5, ErrorCorrectionLevel::Medium);
    // Two bands of the outer one's data inverted, above and below the
    // inner code, its finder, timing and alignment patterns whole.
    let last = written.side - 9;
    let outer = written.damaged(9..22, 9..last).damaged(40..last, 9..last);
    let (outer_module, inner_module) = (4, 2);
    let side = (outer.side + 8) * outer_module;
    let offset = (side - (inner.side + 8) * inner_module) / 2 + 4 * inner_module;
    for quarters in 0..4 {
        let placed = [
            Placed {
                symbol: &inner,
                corners: square(inner.side, (offset, offset), inner_module, quarters),
            },
            Placed {
                symbol: &outer,
                corners: square(
                    outer.side,
                    (4 * outer_module, 4 * outer_module),
                    outer_module,
                    quarters,
                ),
            },
        ];
        let pixels = sharp(side, side, &placed);
        assert_eq!(
            payloads(&read_frame(side, side, side, &pixels)),
            [Ok(inner_payload.clone())],
            "turned by {quarters} quarters"
        );
    }
}

/// Verifies: REQ-QR-4. Technique: scenario, partition (the timing
/// pattern along row 6 scratched dark, and the one along column 6).
/// Oracle: specification (ISO/IEC 18004:2015 6.3.5: two timing patterns;
/// the later passes take a symbol whose other one is damaged).
#[test]
fn a_symbol_with_one_timing_pattern_scratched_reads() {
    let symbol = Symbol::fixture("version-02-quartile-alphanumeric");
    let between = 8..symbol.side - 8;
    for along_row in [true, false] {
        let mut scratched = symbol.clone();
        for place in between.clone() {
            if along_row {
                scratched.rows[6][place] = true;
            } else {
                scratched.rows[place][6] = true;
            }
        }
        let (size, pixels) = upright(&scratched, 3);
        assert_eq!(
            payloads(&read_frame(size, size, size, &pixels)),
            [Ok(b"HELLO WORLD $%*+-./:".to_vec())],
            "the timing pattern along {} 6 scratched",
            if along_row { "row" } else { "column" }
        );
    }
}

/// Verifies: REQ-QR-4, REQ-QR-7. Technique: scenario (found by the
/// property of two symbols side by side, run for 100 000 cases). Oracle:
/// specification (ISO/IEC 18004:2015 6.3.5: a timing pattern alternates
/// module by module).
#[test]
fn two_large_symbols_turned_by_half_a_turn_side_by_side_are_both_read() {
    // Versions 37 and 35 at level L, turned by half a turn, six modules
    // apart, four pixels a module: the groups across the two, as square
    // as their own, took every refinement of the reading until a group was
    // refused where its timing line changes as data does.
    let symbol = |count, seed, mask| {
        of_bytes(count, seed, ErrorCorrectionLevel::Low, mask).map_or_else(
            |refused| panic!("{}", atomos_error::said(&refused)),
            |(payload, written)| (payload, Symbol::of(&written)),
        )
    };
    let (first_payload, first) = symbol(2498, 11_376_546_884_478_281_955, 6);
    let (second_payload, second) = symbol(2208, 14_794_418_545_759_859_496, 3);
    let module = 4;
    let (width, height) = (
        (first.side + 6 + second.side) * module,
        (5 + first.side + 7) * module,
    );
    let placed = [
        Placed {
            symbol: &first,
            corners: square(first.side, (0, 5 * module), module, 2),
        },
        Placed {
            symbol: &second,
            corners: square(
                second.side,
                ((first.side + 6) * module, 5 * module),
                module,
                2,
            ),
        },
    ];
    let pixels = sharp(width, height, &placed);
    let mut expected = vec![Ok(first_payload), Ok(second_payload)];
    expected.sort();
    assert_eq!(
        read_sorted(&read_frame(width, height, width, &pixels)),
        expected
    );
}

/// Verifies: REQ-QR-4, REQ-QR-7. Technique: scenario (found by the
/// property of two symbols side by side, run for 100 000 cases, and kept
/// in `tests/scenes.proptest-regressions`). Oracle: specification (ISO/IEC
/// 18004:2015 6.3.5: a symbol has two timing patterns).
#[test]
fn two_symbols_turned_by_half_a_turn_at_the_frame_s_edge_are_both_read() {
    // Versions 39 at level Q and 23 at level H, turned by half a turn,
    // four modules apart, at the frame's edges, four pixels a module: the
    // groups of a pattern of the larger one with two finder-like shapes of
    // its data, one line between them its timing pattern, took the
    // reading's refinements before its own group, until the first pass took
    // only groups both of whose lines are timing patterns.
    let symbol = |count, seed, level, mask| {
        of_bytes(count, seed, level, mask).map_or_else(
            |refused| panic!("{}", atomos_error::said(&refused)),
            |(payload, written)| (payload, Symbol::of(&written)),
        )
    };
    let (first_payload, first) = symbol(
        1543,
        1_754_570_374_053_932_970,
        ErrorCorrectionLevel::Quartile,
        6,
    );
    let (second_payload, second) = symbol(
        440,
        7_057_495_557_757_048_144,
        ErrorCorrectionLevel::High,
        3,
    );
    assert_eq!((first.side, second.side), (173, 109), "versions 39 and 23");
    let module = 4;
    let (width, height) = ((first.side + 4 + second.side) * module, first.side * module);
    let placed = [
        Placed {
            symbol: &first,
            corners: square(first.side, (0, 0), module, 2),
        },
        Placed {
            symbol: &second,
            corners: square(second.side, ((first.side + 4) * module, 0), module, 2),
        },
    ];
    let pixels = sharp(width, height, &placed);
    let mut expected = vec![Ok(first_payload), Ok(second_payload)];
    expected.sort();
    assert_eq!(
        read_sorted(&read_frame(width, height, width, &pixels)),
        expected
    );
}

/// Verifies: REQ-QR-4. Technique: scenario (a symbol read by one copy of
/// its format beside one damaged past its correction, met first). Oracle:
/// specification (every symbol that reads is taken before any is said
/// not read, so that no group said takes a pattern of one that reads).
#[test]
fn a_symbol_read_by_one_copy_comes_before_one_said_not_read() {
    let unread = Symbol::fixture("version-01-low-byte").damaged(9..21, 9..21);
    let mut covered = Symbol::fixture("version-02-quartile-alphanumeric");
    for place in (0..9).filter(|place| *place != 6) {
        covered.rows[8][place] = true;
        covered.rows[place][8] = true;
    }
    let module = 3;
    let (width, height) = (
        (4 + unread.side + 8 + covered.side + 4) * module,
        (covered.side + 8) * module,
    );
    let placed = [
        Placed {
            symbol: &unread,
            corners: square(unread.side, (4 * module, 4 * module), module, 0),
        },
        Placed {
            symbol: &covered,
            corners: square(
                covered.side,
                ((4 + unread.side + 8) * module, 4 * module),
                module,
                0,
            ),
        },
    ];
    let pixels = sharp(width, height, &placed);
    assert_eq!(
        payloads(&read_frame(width, height, width, &pixels)),
        [
            Ok(b"HELLO WORLD $%*+-./:".to_vec()),
            Err(
                "a block of codewords holds more errors than its error correction corrects"
                    .to_owned()
            ),
        ]
    );
}
