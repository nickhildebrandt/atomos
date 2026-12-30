// SPDX-License-Identifier: Apache-2.0

//! The decode held to its budget: its output and working set reserved
//! from the frame's header before a scan is read, the working set given
//! back when it is done, its work spent at each row of blocks, and a
//! refusal or a stale request ending it with no samples.

mod common;

use std::num::NonZeroU16;

use atomos_budget::{Budget, Cancellation, Exhausted, Limits, Resource, Stop};
use atomos_jpeg::{Damage, Error, Jpeg, Output, Size, restated};

use common::{budget, fixture, unlimited};

/// The bytes a decode of `rgb.jpg` holds while it runs: its output, 32 by
/// 24 by 3, and the rows a row of its MCUs is decoded into -- 27 rows of
/// its padded width of 32 for each of its three components sampled alike,
/// and the upsampler's 8, two bytes a sample. A sequential frame whose one
/// scan holds every component keeps no coefficients.
const RGB_HELD: u64 = 32 * 24 * 3 + RGB_ROWS;

/// The bytes of the rows `rgb.jpg`'s rows of MCUs are decoded into.
const RGB_ROWS: u64 = 32 * (27 * 3 + 8) * 2;

/// `data` decoded for a screen, whole, on `budget`.
fn on(data: &[u8], budget: &Budget) -> Result<atomos_jpeg::Decoded, Error> {
    Jpeg::read(data, Damage::Refused, budget)?.decode(Output::Screen, Size::Whole, budget)
}

/// Verifies: REQ-PDF-17. Technique: boundary. Oracle: specification.
/// The bytes the decoder's working set needs, granted, decode the picture
/// and keep the output's alone once it is done; one byte fewer refuses it
/// before the decode, said as the budget's refusal of what was asked;
/// and every byte comes back when the samples are dropped.
#[test]
fn a_jpeg_s_working_set_is_reserved_before_it_is_decoded() {
    let data = fixture("rgb.jpg");
    let exact = budget(RGB_HELD, u64::MAX);
    let decoded = on(&data, &exact).expect("decoded");
    assert_eq!(decoded.reservation.bytes(), 32 * 24 * 3);
    assert_eq!(exact.drawn(Resource::Bytes), 32 * 24 * 3);
    assert_eq!(exact.most_held(), RGB_HELD);
    drop(decoded);
    assert_eq!(exact.drawn(Resource::Bytes), 0);

    let short = budget(RGB_HELD - 1, u64::MAX);
    assert!(matches!(
        on(&data, &short),
        Err(Error::Stopped(Stop::Exhausted(Exhausted {
            resource: Resource::Bytes,
            asked: RGB_HELD,
            available,
        }))) if available == RGB_HELD - 1
    ));
    assert_eq!(short.most_held(), 0);
}

/// Verifies: REQ-PDF-17. Technique: boundary. Oracle: specification.
/// The working set is the frame's, at any scale: a decode at an eighth
/// holds its small output, the frame's rows and its components' samples
/// at an eighth of each side -- 4 by 3 of each of three, two bytes each
/// -- so a budget one byte short of all three refuses it.
#[test]
fn a_reduced_decode_reserves_the_whole_frame_s_working_set() {
    let data = fixture("rgb.jpg");
    let held = 4 * 3 * 3 + RGB_ROWS + 4 * 3 * 3 * 2;
    let eighth = Size::AtLeast {
        width: 4,
        height: 3,
    };
    let exact = budget(held, u64::MAX);
    let decoded = Jpeg::read(&data, Damage::Refused, &unlimited())
        .expect("read")
        .decode(Output::Screen, eighth, &exact)
        .expect("decoded");
    assert_eq!(decoded.reservation.bytes(), 4 * 3 * 3);
    let short = budget(held - 1, u64::MAX);
    assert!(matches!(
        Jpeg::read(&data, Damage::Refused, &unlimited())
            .expect("read")
            .decode(Output::Screen, eighth, &short),
        Err(Error::Stopped(Stop::Exhausted(_)))
    ));
}

/// Verifies: REQ-PDF-18. Technique: boundary, fault-injection. Oracle:
/// specification. The work a budget has decides: enough for the decode's
/// rows of MCUs decodes it, one unit or more a row; a unit short stops it,
/// and none at its first row, said as the budget's stop, its bytes given
/// back; a request gone stale stops it with the request's stop.
#[test]
fn a_jpeg_s_decode_stops_when_its_work_or_its_request_ends() {
    let data = fixture("rgb.jpg");
    let measured = budget(u64::MAX, u64::MAX - 1);
    let decoded = on(&data, &measured).expect("decoded");
    assert_eq!(decoded.samples.len(), 32 * 24 * 3);
    // 24 rows are three rows of MCUs of 8, a unit each at least.
    let spent = measured.drawn(Resource::Work);
    assert!(spent >= 3, "one unit a row of MCUs at least: {spent}");

    let enough = budget(u64::MAX, spent);
    assert!(on(&data, &enough).is_ok());
    let short = budget(u64::MAX, spent - 1);
    assert!(matches!(
        on(&data, &short),
        Err(Error::Stopped(Stop::Exhausted(Exhausted {
            resource: Resource::Work,
            ..
        })))
    ));
    assert_eq!(short.drawn(Resource::Bytes), 0);
    let none = budget(u64::MAX, 0);
    assert!(matches!(
        on(&data, &none),
        Err(Error::Stopped(Stop::Exhausted(Exhausted {
            resource: Resource::Work,
            asked,
            available: 0,
        }))) if asked >= 1
    ));
    assert_eq!(none.drawn(Resource::Work), 0);
    assert_eq!(none.drawn(Resource::Bytes), 0);

    let cancellation = Cancellation::new();
    let stale = unlimited().with_ticket(cancellation.ticket());
    cancellation.advance();
    assert!(matches!(
        on(&data, &stale),
        Err(Error::Stopped(Stop::Cancelled(_)))
    ));
}

/// Verifies: REQ-PDF-18. Technique: partition. Oracle: specification.
/// A budget nothing can stop -- no limit of work on it or an ancestor, no
/// request's ticket -- is not polled, so no work is drawn from it; one
/// whose parent limits work, or that carries a ticket, is.
#[test]
fn a_budget_nothing_can_stop_is_not_polled() {
    let data = fixture("rgb.jpg");
    let free = unlimited();
    on(&data, &free).expect("decoded");
    assert_eq!(free.drawn(Resource::Work), 0);
    let parent = budget(u64::MAX, 1 << 40);
    let child = parent.child(Limits {
        bytes: u64::MAX,
        work: u64::MAX,
    });
    on(&data, &child).expect("decoded");
    assert!(child.drawn(Resource::Work) >= 3);
    let cancellation = Cancellation::new();
    let ticketed = unlimited().with_ticket(cancellation.ticket());
    on(&data, &ticketed).expect("decoded");
    assert!(ticketed.drawn(Resource::Work) >= 3);
}

/// Verifies: REQ-PDF-18. Technique: metamorphic. Oracle: relation. A
/// picture decoded at an eighth spends at least the work of the whole:
/// each row of blocks is paid for by the frame's samples it decodes, every
/// coefficient read whatever the scale.
#[test]
fn a_picture_decoded_small_spends_the_work_of_its_frame() {
    let data = fixture("rgb-64.jpg");
    let spent = |size| {
        let measured = budget(u64::MAX, u64::MAX - 1);
        Jpeg::read(&data, Damage::Refused, &unlimited())
            .expect("read")
            .decode(Output::Screen, size, &measured)
            .expect("decoded");
        measured.drawn(Resource::Work)
    };
    let (small, whole) = (
        spent(Size::AtLeast {
            width: 8,
            height: 8,
        }),
        spent(Size::Whole),
    );
    assert!(small >= whole, "{small} units at an eighth, {whole} whole");
    // A unit or more a 1,024 of the frame's 64 by 64 by 3 samples.
    assert!(whole >= 64 * 64 * 3 / 1024, "{whole} units whole");
}

/// Verifies: REQ-PDF-17, REQ-PDF-22. Technique: boundary, partition.
/// Oracle: specification. A frame that states a larger area than the size
/// asked for is restated at it, a copy whose bytes are reserved -- one
/// byte fewer refuses it -- and read at that size; a frame of no larger
/// area, data with no frame or an end of image before it are read as they
/// are; fill bytes and stuffed zeros before the frame's marker (T.81
/// B.1.1.2) and a segment the decoder skips are read past.
#[test]
fn a_frame_larger_than_its_size_is_restated_in_a_reserved_copy() {
    let data = fixture("rgb.jpg");
    let side = |value| NonZeroU16::new(value).expect("non-zero");
    let copy = u64::try_from(data.len()).expect("small");

    let exact = budget(copy, u64::MAX);
    let fitted = restated(&data, side(16), side(16), &exact).expect("restated");
    assert!(fitted.is_copy());
    assert_eq!(exact.drawn(Resource::Bytes), copy);
    let jpeg = Jpeg::read(&fitted, Damage::Refused, &unlimited()).expect("read");
    assert_eq!((jpeg.width(), jpeg.height()), (16, 16));
    let decoded = jpeg
        .decode(Output::Screen, Size::Whole, &unlimited())
        .expect("decoded");
    assert_eq!((decoded.width, decoded.height), (16, 16));
    drop(fitted);
    assert_eq!(exact.drawn(Resource::Bytes), 0);

    let short = budget(copy - 1, u64::MAX);
    assert!(matches!(
        restated(&data, side(16), side(16), &short),
        Err(Error::Stopped(Stop::Exhausted(_)))
    ));

    let none = budget(0, 0);
    for (width, height) in [(32, 24), (64, 48), (24, 32)] {
        let given = restated(&data, side(width), side(height), &none).expect("given");
        assert!(!given.is_copy(), "{width} by {height}");
        assert_eq!(&*given, &data[..]);
    }
    // An end of image before any frame ends the header too.
    let ended = [&data[..2], &[0xFF, 0xD9][..], &data[2..]].concat();
    for unframed in [&b"no jpeg at all"[..], &data[..20], &ended[..]] {
        let given = restated(unframed, side(1), side(1), &none).expect("given");
        assert_eq!(&*given, unframed);
    }
    // Cut inside the frame's header, before its sides.
    let frame = common::marker(&data, 0xC0);
    let cut = &data[..frame + 6];
    assert_eq!(
        &*restated(cut, side(1), side(1), &none).expect("given"),
        cut
    );

    // Before the frame: fill bytes; a stuffed zero after a marker's `FF`
    // and a byte that is then no marker's; and a segment of a marker the
    // decoder knows nothing of (TEM), skipped by its length, whose bytes
    // would read as a frame of 16 by 16 and one component -- each read
    // past as the decoder reads past it, to the frame the decoder reads.
    let hidden = [
        &[0xFF, 0x01, 0x00, 0x0F][..],
        &[
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x10, 0x00, 0x10, 0x01, 0x01, 0x11, 0x00,
        ],
    ]
    .concat();
    for inserted in [&[0xFF, 0xFF][..], &[0xFF, 0x00, 0x12][..], &hidden[..]] {
        let before = [&data[..frame], inserted, &data[frame..]].concat();
        let fitted = restated(&before, side(16), side(16), &unlimited()).expect("restated");
        assert!(fitted.is_copy(), "{inserted:02x?}");
        // Read with its damage concealed, as PDF reads it: the decoder
        // refuses the bytes before a marker where damage is refused.
        let jpeg = Jpeg::read(&fitted, Damage::Concealed, &unlimited()).expect("read");
        assert_eq!(
            (jpeg.width(), jpeg.height(), jpeg.components()),
            (16, 16, 3),
            "{inserted:02x?}"
        );
    }
}

/// Verifies: REQ-PDF-17, REQ-PDF-22. Technique: boundary. Oracle:
/// specification. A frame that states no height, its height said by a DNL
/// marker after its first scan (T.81 B.2.5), is restated at the height
/// asked for in a reserved copy and keeps its width, however narrow the
/// size asked for, and decodes, its damage concealed, as the frame that
/// states it.
#[test]
fn a_frame_without_a_height_is_restated_at_the_height_asked() {
    let data = fixture("rgb.jpg");
    let frame = common::marker(&data, 0xC0);
    // The frame states no height; a DNL marker of 24 lines follows the
    // scan, before the end of the image.
    let mut heightless = data.clone();
    heightless[frame + 5..frame + 7].copy_from_slice(&[0, 0]);
    let end = heightless.len() - 2;
    heightless.splice(end..end, [0xFF, 0xDC, 0x00, 0x04, 0x00, 0x18]);
    let mut stated = data.clone();
    stated.splice(end..end, [0xFF, 0xDC, 0x00, 0x04, 0x00, 0x18]);
    let side = |value| NonZeroU16::new(value).expect("non-zero");
    let copy = u64::try_from(heightless.len()).expect("small");

    let exact = budget(copy, u64::MAX);
    let fitted = restated(&heightless, side(64), side(24), &exact).expect("restated");
    assert!(fitted.is_copy());
    assert_eq!(exact.drawn(Resource::Bytes), copy);
    assert_eq!(&*fitted, &stated[..]);
    // Read with its damage concealed, as PDF reads it: the decoder refuses
    // a DNL marker after a frame that states its height where damage is
    // refused.
    let decoded = Jpeg::read(&fitted, Damage::Concealed, &unlimited())
        .expect("read")
        .decode(Output::Screen, Size::Whole, &unlimited())
        .expect("decoded");
    let whole = on(&data, &unlimited()).expect("decoded");
    assert_eq!(
        (decoded.width, decoded.height, decoded.samples),
        (32, 24, whole.samples)
    );

    // Narrower asked for, the frame keeps its width, by which its rows of
    // blocks are read.
    let narrower = restated(&heightless, side(16), side(24), &unlimited()).expect("restated");
    assert_eq!(&*narrower, &stated[..]);
}

/// The segment of marker `code` whose body is `body`: the marker, the
/// length, which counts itself, and the body.
fn segment(code: u8, body: &[u8]) -> Vec<u8> {
    let mut segment = vec![0xFF, code];
    segment.extend(u16::try_from(body.len() + 2).expect("small").to_be_bytes());
    segment.extend(body);
    segment
}

/// `data` with `segments` -- each its marker's code and its body -- after
/// its start of image.
fn carrying(data: &[u8], segments: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut carrying = data[..2].to_vec();
    for (code, body) in segments {
        carrying.extend(segment(*code, body));
    }
    carrying.extend_from_slice(&data[2..]);
    carrying
}

/// Verifies: REQ-PDF-17. Technique: partition. Oracle: specification.
/// The decoder reads the segments it keeps wherever they stand, not only
/// before the first scan: an ICC profile's chunk of 1,016 bytes by its
/// length between a progressive frame's first and second scans, and one
/// after a restart marker within a scan's data -- which has no length, so
/// the segment's marker is the next -- and after scan data of every
/// length to 70 bytes is reserved twice over, as one before the scan is,
/// before the header is read.
#[test]
fn a_segment_kept_after_the_first_scan_is_reserved_too() {
    let mut body = b"ICC_PROFILE\0".to_vec();
    body.extend([1, 1]);
    body.extend([0x5A; 1000]);
    let chunk = segment(0xE2, &body);
    let kept = 2 * 1016;

    let progressive = fixture("progressive.jpg");
    let second_scan = progressive
        .windows(2)
        .enumerate()
        .filter(|(_, window)| *window == [0xFF, 0xDA])
        .nth(1)
        .map(|(at, _)| at)
        .expect("a second scan");
    let between = [
        &progressive[..second_scan],
        &chunk,
        &progressive[second_scan..],
    ]
    .concat();

    let restarted = fixture("rgb-restart.jpg");
    let restart = restarted
        .windows(2)
        .position(|window| matches!(window, [0xFF, 0xD0..=0xD7]))
        .expect("a restart marker")
        + 2;
    let within = [&restarted[..restart], &chunk, &restarted[restart..]].concat();

    // And after a scan's data of an `FF` stuffed with a zero, a datum's,
    // and up to 70 bytes more, none of them `FF`, so that the chunk's
    // marker stands at every offset of the walk's reading of them, a block
    // of 32 bytes at a time and the rest.
    let rgb = fixture("rgb.jpg");
    let scan = rgb
        .windows(2)
        .position(|window| window == [0xFF, 0xDA])
        .expect("a scan");
    let data_start = scan + 2 + usize::from(u16::from_be_bytes([rgb[scan + 2], rgb[scan + 3]]));
    let after: Vec<Vec<u8>> = (0..=70)
        .map(|length| {
            [
                &rgb[..data_start],
                &[0xFF, 0x00],
                &vec![0x11; length],
                &chunk,
                &rgb[data_start..],
            ]
            .concat()
        })
        .collect();

    for data in [between, within].into_iter().chain(after) {
        let exact = budget(kept, u64::MAX);
        let jpeg = Jpeg::read(&data, Damage::Concealed, &exact).expect("read");
        assert_eq!(exact.drawn(Resource::Bytes), kept);
        drop(jpeg);
        assert!(matches!(
            Jpeg::read(&data, Damage::Concealed, &budget(kept - 1, u64::MAX)),
            Err(Error::Stopped(Stop::Exhausted(_)))
        ));
    }
}

/// Verifies: REQ-PDF-17. Technique: boundary, partition. Oracle:
/// specification. The segments whose bodies the decoder keeps a copy of
/// -- an ICC profile's two `APP2` chunks, of 616 and 416 bytes by the
/// lengths they state, an XMP packet's `APP1` of 131 and an IPTC record's
/// `APP13` of 116 -- are reserved twice over before the header is read,
/// a copy each and the whole their parts are joined into, and held until
/// the header is dropped; one byte fewer refuses the read. A comment
/// (`COM`), whose body the decoder passes over, is not reserved.
#[test]
fn a_header_reserves_the_segments_the_decoder_keeps() {
    let profile: Vec<u8> = (0..=255).cycle().take(1000).collect();
    let mut segments = Vec::new();
    for (index, chunk) in profile.chunks(600).enumerate() {
        let mut body = b"ICC_PROFILE\0".to_vec();
        body.extend([u8::try_from(index + 1).expect("small"), 2]);
        body.extend_from_slice(chunk);
        segments.push((0xE2, body));
    }
    let mut xmp = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
    xmp.extend([b'x'; 100]);
    segments.push((0xE1, xmp));
    let mut iptc = b"Photoshop 3.0\0".to_vec();
    iptc.extend([0; 100]);
    segments.push((0xED, iptc));
    segments.push((0xFE, vec![b'c'; 500]));
    let data = carrying(&fixture("rgb.jpg"), &segments);
    let kept = 2 * (616 + 416 + 131 + 116);

    let exact = budget(kept, u64::MAX);
    let jpeg = Jpeg::read(&data, Damage::Refused, &exact).expect("read");
    assert_eq!(exact.drawn(Resource::Bytes), kept);
    assert_eq!(jpeg.icc_profile(), Some(profile));
    drop(jpeg);
    assert_eq!(exact.drawn(Resource::Bytes), 0);

    let short = budget(kept - 1, u64::MAX);
    assert!(matches!(
        Jpeg::read(&data, Damage::Refused, &short),
        Err(Error::Stopped(Stop::Exhausted(_)))
    ));
}

/// Verifies: REQ-PDF-17. Technique: boundary, partition. Oracle:
/// specification. The coefficients a frame keeps until its last scan, as
/// the decoder keeps them: a progressive frame whose chroma is sampled at
/// half of each side (4:2:0) the blocks of its MCUs of 16 samples a side,
/// six each -- four of luma, one of each chroma -- 2 by 2 of them over 32
/// by 24, two bytes a coefficient and eight a block for the mask of its
/// coefficients that are not zero; a sequential frame of three scans of
/// one component each its 4 by 3 MCUs of three blocks, four bytes a
/// coefficient. Beside them each holds its output and the rows of its
/// padded width a row of its MCUs is decoded into, 27 a component per
/// vertical factor and 8; one byte fewer refuses each before the decode.
#[test]
fn a_frame_reserves_the_coefficients_it_keeps() {
    for (name, held) in [
        (
            "rgb-420-progressive.jpg",
            32 * 24 * 3 + 2 * 2 * 6 * (64 * 2 + 8) + 32 * (27 * 2 * 3 + 8) * 2,
        ),
        ("rgb-scans.jpg", RGB_HELD + 4 * 3 * 3 * 64 * 4),
    ] {
        let data = fixture(name);
        let exact = budget(held, u64::MAX);
        let decoded = on(&data, &exact).expect("decoded");
        assert_eq!((decoded.width, decoded.height), (32, 24), "{name}");
        assert_eq!(exact.most_held(), held, "{name}");
        let short = budget(held - 1, u64::MAX);
        assert!(
            matches!(
                on(&data, &short),
                Err(Error::Stopped(Stop::Exhausted(Exhausted { asked, .. }))) if asked == held
            ),
            "{name}"
        );
    }
}

/// Verifies: REQ-PDF-17. Technique: partition. Oracle: specification.
/// Data cut inside their last scan, their damage concealed, are decoded
/// incrementally, and the decoder holds a copy beside the coefficients it
/// keeps: a progressive frame decodes its scans into a second set of its
/// coefficients and masks -- `rgb-420-progressive.jpg`'s 2 by 2 MCUs of
/// six blocks --, a sequential frame of several scans backs up a row of
/// MCUs' coefficients -- `rgb-scans.jpg`'s 4 MCUs of three blocks, four
/// bytes a coefficient --, and a frame of one scan holding every
/// component keeps none. The same data under refused damage, decoded in
/// one go, reserve no copy.
#[test]
fn a_cut_decode_reserves_the_copy_it_decodes_into() {
    for (name, copy) in [
        ("rgb-420-progressive.jpg", 2 * 2 * 6 * (64 * 2 + 8)),
        ("rgb-scans.jpg", 4 * 3 * 64 * 4),
        ("rgb.jpg", 0),
    ] {
        let data = fixture(name);
        let cut = &data[..data.len() - 4];
        let held = |damage| {
            let budget = unlimited();
            let decoded = Jpeg::read(cut, damage, &budget)
                .and_then(|jpeg| jpeg.decode(Output::Screen, Size::Whole, &budget));
            (decoded.is_ok(), budget.most_held())
        };
        let (concealed, held_concealed) = held(Damage::Concealed);
        let (refused, held_refused) = held(Damage::Refused);
        assert!(concealed && !refused, "{name}");
        assert_eq!(held_concealed - held_refused, copy, "{name}");
    }
}

/// Verifies: REQ-PDF-17. Technique: partition. Oracle: specification. A
/// child budget's decode draws its bytes from every ancestor as well, so
/// that a document's budget holds what its images' decodes hold.
#[test]
fn a_child_budget_s_decode_is_held_by_its_ancestors() {
    let document = Budget::new(Limits::UNLIMITED);
    let decode = document.child(Limits {
        bytes: u64::MAX,
        work: u64::MAX,
    });
    let decoded = on(&fixture("rgb.jpg"), &decode).expect("decoded");
    assert_eq!(document.drawn(Resource::Bytes), 32 * 24 * 3);
    assert_eq!(document.most_held(), RGB_HELD);
    drop(decoded);
    assert_eq!(document.drawn(Resource::Bytes), 0);
}
