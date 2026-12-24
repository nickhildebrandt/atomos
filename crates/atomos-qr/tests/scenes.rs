// SPDX-License-Identifier: Apache-2.0

//! Symbols as a camera sees them: turned, seen at an angle, damaged, two in
//! one frame, in a frame whose rows carry padding -- and frames with no
//! symbol at all. The requirement: the Camera finds every symbol in its
//! viewfinder however it is held, reads one that Reed-Solomon can mend,
//! says why one it cannot was not read, and finds nothing in a frame
//! without a symbol.

mod common;

use atomos_qr::{Error, ErrorCorrectionLevel, Grey, Part, Refused, Segment, encode, read};

use common::{Placed, Symbol, real, rendered, turned, upright, whole};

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
    // A linear congruential generator's bytes: deterministic noise.
    let mut state: u32 = 0x2545_F491;
    let pixels: Vec<u8> = (0..200 * 150)
        .map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            state.to_be_bytes()[0]
        })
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
