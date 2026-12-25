// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `tests/cancel.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); its cancellation is atomos_budget's ticket here, and
// the bytes, the fuel and the stream of hayro's issue 1549 are atomos's
// own.

//! The decode held to its budget: a codestream of a hundred bytes that
//! states an image of four billion samples a side refused before any
//! plane exists; the bytes of a read and a decode exactly at their
//! boundary and one byte below it, on three fixtures; the fuel the same
//! way; a stale request stopped before and after the header is read;
//! and every byte given back when the image and the decode are dropped.

mod common;

use atomos_budget::{Budget, Cancellation, Cancelled, Exhausted, Limits, Resource, Stop};
use atomos_error::said;
use atomos_jpeg2000::{Decoded, Error, Image, Settings};

use common::{Picture, reference, stream, unlimited};

/// A budget of `bytes` and `work`.
fn budget(bytes: u64, work: u64) -> Budget {
    Budget::new(Limits { bytes, work })
}

/// `data` read and decoded on `budget`.
fn attempt(data: &[u8], budget: &Budget) -> Result<Decoded, Error> {
    let image = Image::read(data, &Settings::default(), budget)?;
    image.decode(budget)
}

/// A codestream of one tile and three 8-bit components stating an image
/// of `width` by `height`, its tile one byte of data: SOC, SIZ, COD of
/// five levels, QCD without quantisation, SOT, SOD and EOC.
fn stated(width: u32, height: u32) -> Vec<u8> {
    let mut data = vec![0xFF, 0x4F, 0xFF, 0x51, 0x00, 0x2F, 0x00, 0x00];
    for value in [width, height, 0, 0, width, height, 0, 0] {
        data.extend_from_slice(&value.to_be_bytes());
    }
    data.extend_from_slice(&[0x00, 0x03]);
    for _ in 0..3 {
        data.extend_from_slice(&[0x07, 0x01, 0x01]);
    }
    data.extend_from_slice(&[0xFF, 0x52, 0x00, 0x0C, 0x00, 0x00, 0x00, 0x01, 0x00]);
    data.extend_from_slice(&[0x05, 0x04, 0x04, 0x00, 0x01]);
    data.extend_from_slice(&[0xFF, 0x5C, 0x00, 0x13, 0x40]);
    data.extend_from_slice(&[0x40; 16]);
    data.extend_from_slice(&[0xFF, 0x90, 0x00, 0x0A, 0x00, 0x00]);
    data.extend_from_slice(&15_u32.to_be_bytes());
    data.extend_from_slice(&[0x00, 0x01, 0xFF, 0x93, 0x00, 0xFF, 0xD9]);
    data
}

/// Verifies: REQ-PDF-17. Technique: partition. Oracle: specification.
/// (A stand-in for hayro's issue 1549, whose 97-byte stream is not
/// carried: the same shape -- a SIZ stating 2^32-1 samples a side, three
/// components -- in a codestream of 103 bytes built here. An image whose
/// planes no `u64` counts is refused as a size past the budget, asked
/// `u64::MAX`; the budget then holds only the header's lists, and nothing
/// once the image is dropped.)
#[test]
fn an_image_of_four_billion_samples_a_side_is_refused_before_any_plane() {
    let data = stated(u32::MAX, u32::MAX);
    assert_eq!(data.len(), 103);
    let budget = budget(256 << 20, u64::MAX);
    let image = Image::read(&data, &Settings::default(), &budget).expect("the header reads");
    assert_eq!((image.width(), image.height()), (u32::MAX, u32::MAX));
    assert_eq!(image.component_count(), 3);
    let header = budget.drawn(Resource::Bytes);
    assert!(header < 64 << 10, "the header's lists hold {header} bytes");
    assert_eq!(
        image.decode(&budget).map(|decoded| decoded.samples().len()),
        Err(Error::Stopped(Stop::Exhausted(Exhausted {
            resource: Resource::Bytes,
            asked: u64::MAX,
            available: (256 << 20) - header,
        })))
    );
    assert_eq!(budget.drawn(Resource::Bytes), header);
    drop(image);
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-17. Technique: partition. Oracle: specification.
/// (40,000 by 40,000 by three components: the planes and the output
/// counted, asked at once and refused, nothing allocated.)
#[test]
fn an_image_past_the_budget_is_refused_with_its_planes_asked() {
    let data = stated(40_000, 40_000);
    let budget = budget(256 << 20, u64::MAX);
    let image = Image::read(&data, &Settings::default(), &budget).expect("the header reads");
    let header = budget.drawn(Resource::Bytes);
    let samples = 40_000_u64 * 40_000;
    match image.decode(&budget) {
        Err(Error::Stopped(Stop::Exhausted(Exhausted {
            resource: Resource::Bytes,
            asked,
            ..
        }))) => {
            assert!(asked >= samples * 3 * 4 + samples * 3, "asked {asked}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(budget.drawn(Resource::Bytes), header);
}

/// The least of `resource` a budget must have for the stream `name` to
/// be read and decoded, found by bisection.
fn least(name: &str, resource: Resource) -> u64 {
    let data = stream(name);
    let decodes = |amount: u64| {
        let budget = match resource {
            Resource::Bytes => budget(amount, u64::MAX),
            Resource::Work => budget(u64::MAX, amount),
        };
        attempt(&data, &budget).is_ok()
    };
    let (mut low, mut high) = (0, 1 << 32);
    assert!(decodes(high), "{name} decodes within 2^32");
    while low + 1 < high {
        let middle = low + (high - low) / 2;
        if decodes(middle) {
            high = middle;
        } else {
            low = middle;
        }
    }
    high
}

/// Asserts that the stream `name` decodes to `expected` with exactly
/// `amount` of `resource`, and stops with that resource exhausted and no
/// image with one less; every byte back in both.
fn assert_boundary(name: &str, resource: Resource, amount: u64, expected: &str) {
    let data = stream(name);
    let limited = |amount: u64| match resource {
        Resource::Bytes => budget(amount, u64::MAX),
        Resource::Work => budget(u64::MAX, amount),
    };
    let enough = limited(amount);
    let decoded =
        attempt(&data, &enough).unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
    reference(expected).compare(
        name,
        &Picture {
            width: decoded.width(),
            height: decoded.height(),
            channels: decoded.channels(),
            samples: decoded.samples().to_vec(),
        },
    );
    drop(decoded);
    assert_eq!(enough.drawn(Resource::Bytes), 0);

    let short = limited(amount - 1);
    match attempt(&data, &short) {
        Err(Error::Stopped(Stop::Exhausted(exhausted))) => {
            assert_eq!(exhausted.resource, resource, "{name}");
        }
        other => panic!("{name}: {other:?}"),
    }
    assert_eq!(short.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-17. Technique: boundary. Oracle: specification.
/// (A grey image of 128 by 96: at least its plane of `f32` and its
/// output, 5 bytes a sample.)
#[test]
fn a_grey_decode_needs_its_bytes_exactly() {
    let bytes = least("codestream_gray", Resource::Bytes);
    assert!(bytes >= 128 * 96 * 5, "{bytes}");
    assert_boundary("codestream_gray", Resource::Bytes, bytes, "main_r");
}

/// Verifies: REQ-PDF-17. Technique: boundary. Oracle: specification.
/// (Four components in a position progression: at least four planes and
/// four channels of output, 20 bytes a sample.)
#[test]
fn a_decode_of_four_components_needs_its_bytes_exactly() {
    let bytes = least("packets_progression_rpcl", Resource::Bytes);
    assert!(bytes >= 128 * 96 * 20, "{bytes}");
    assert_boundary(
        "packets_progression_rpcl",
        Resource::Bytes,
        bytes,
        "main_rgba",
    );
}

/// Verifies: REQ-PDF-17. Technique: boundary. Oracle: specification.
/// (A palette resolved: the index plane, a plane for each of its three
/// columns and three channels of output.)
#[test]
fn a_decode_resolving_a_palette_needs_its_bytes_exactly() {
    let data = stream("palette_basic");
    let image = Image::read(&data, &Settings::default(), &unlimited()).expect("the file reads");
    let (width, height) = image.decoded_size();
    let samples = u64::from(width) * u64::from(height);
    let bytes = least("palette_basic", Resource::Bytes);
    assert!(bytes >= samples * (4 + 3 * 4 + 3), "{bytes}");
    assert_boundary("palette_basic", Resource::Bytes, bytes, "palette_basic");
}

/// Verifies: REQ-PDF-18. Technique: boundary. Oracle: invariant.
/// (At least a unit a row for the level shift and one for the output.)
#[test]
fn a_grey_decode_needs_its_fuel_exactly() {
    let work = least("codestream_gray", Resource::Work);
    assert!(work >= 2 * 96, "{work}");
    assert_boundary("codestream_gray", Resource::Work, work, "main_r");
}

/// Verifies: REQ-PDF-18. Technique: boundary. Oracle: invariant.
/// (At least a unit a row of each component's level shift.)
#[test]
fn a_decode_of_four_components_needs_its_fuel_exactly() {
    let work = least("packets_progression_rpcl", Resource::Work);
    assert!(work >= 4 * 96, "{work}");
    assert_boundary(
        "packets_progression_rpcl",
        Resource::Work,
        work,
        "main_rgba",
    );
}

/// Verifies: REQ-PDF-18. Technique: boundary. Oracle: invariant.
/// (Every code-block style: the most passes a code-block has.)
#[test]
fn a_decode_of_every_code_block_style_needs_its_fuel_exactly() {
    let work = least("code_blocks_all_styles", Resource::Work);
    assert!(work >= 96, "{work}");
    assert_boundary("code_blocks_all_styles", Resource::Work, work, "main_r");
}

/// Verifies: REQ-PDF-18. Technique: state-transition. Oracle: specification.
/// (Upstream's cancel.rs: the request made stale between reading the
/// header and decoding stops the decode, with no image, every byte
/// back.)
#[test]
fn a_request_made_stale_before_the_decode_stops_it() {
    let data = stream("code_blocks_all_styles");
    let cancellation = Cancellation::new();
    let budget = unlimited().with_ticket(cancellation.ticket());
    let image = Image::read(&data, &Settings::default(), &budget).expect("the header reads");
    let current = cancellation.advance();
    assert_eq!(
        image.decode(&budget).map(|decoded| decoded.samples().len()),
        Err(Error::Stopped(Stop::Cancelled(Cancelled {
            generation: 0,
            current,
        })))
    );
    drop(image);
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-18. Technique: state-transition. Oracle: specification.
/// (A stale request stops the read of the tile-parts too.)
#[test]
fn a_request_made_stale_before_the_read_stops_it() {
    let data = stream("code_blocks_all_styles");
    let cancellation = Cancellation::new();
    let budget = unlimited().with_ticket(cancellation.ticket());
    let current = cancellation.advance();
    assert_eq!(
        Image::read(&data, &Settings::default(), &budget).map(|image| image.width()),
        Err(Error::Stopped(Stop::Cancelled(Cancelled {
            generation: 0,
            current,
        })))
    );
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-18. Technique: state-transition. Oracle: specification.
/// (A current ticket lets the decode through.)
#[test]
fn a_current_request_decodes() {
    let data = stream("code_blocks_all_styles");
    let cancellation = Cancellation::new();
    let budget = unlimited().with_ticket(cancellation.ticket());
    let decoded = attempt(&data, &budget).expect("the decode");
    assert_eq!(decoded.samples().len(), 128 * 96);
}
