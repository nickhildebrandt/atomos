// SPDX-License-Identifier: Apache-2.0

//! Symbols as a camera sees them: turned, seen at an angle, damaged, two in
//! one frame, in a frame whose rows carry padding -- and frames with no
//! symbol at all. The requirement: the Camera finds every symbol in its
//! viewfinder however it is held, reads one that Reed-Solomon can mend,
//! says why one it cannot was not read, and finds nothing in a frame
//! without a symbol.

mod common;

use atomos_qr::{Error, Grey, Point, read};

use common::{Placed, Symbol, rendered, turned, upright};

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
                .map(|code| code.payload.clone())
                .map_err(|error| atomos_error::said(error))
        })
        .collect()
}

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

#[test]
fn a_code_s_corners_are_the_symbol_s_edges_in_the_frame() {
    // Version 1 upright at four pixels a module: the symbol from 16 to
    // 100, inside its quiet zone of four modules.
    let symbol = Symbol::fixture("version-01-low-byte");
    let (size, pixels) = upright(&symbol, 4);
    let codes = read_frame(size, size, size, &pixels);
    let corners = codes
        .first()
        .and_then(|code| code.as_ref().ok())
        .map(|code| code.corners)
        .expect("one code");
    let expected = [
        Point { x: 16, y: 16 },
        Point { x: 100, y: 16 },
        Point { x: 100, y: 100 },
        Point { x: 16, y: 100 },
    ];
    for (found, expected) in corners.iter().zip(expected) {
        assert!(
            (found.x - expected.x).abs() <= 2 && (found.y - expected.y).abs() <= 2,
            "{corners:?} are the symbol's corners {expected:?} within two pixels"
        );
    }
}

#[test]
fn a_flat_frame_holds_no_code() {
    assert_eq!(read_frame(64, 48, 64, &[128; 64 * 48]), []);
    assert_eq!(read_frame(1, 1, 1, &[0]), [], "a single pixel");
}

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

#[test]
fn a_frame_the_camera_cannot_describe_is_refused_before_it_is_read() {
    assert_eq!(
        Grey::new(0, 10, 0, &[]).err(),
        Some(Error::Empty {
            width: 0,
            height: 10
        })
    );
    assert!(matches!(
        Grey::new(10, 10, 9, &[0; 100]),
        Err(Error::StrideShorterThanRow { .. })
    ));
    assert!(matches!(
        Grey::new(10, 10, 10, &[0; 99]),
        Err(Error::ShortPixels {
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
