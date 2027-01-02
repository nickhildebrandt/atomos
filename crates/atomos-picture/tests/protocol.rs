// SPDX-License-Identifier: GPL-3.0-or-later

//! The decode helper's protocol: every request and message written reads
//! back as itself, every input reads or is refused without a panic, every
//! malformation names itself, every code names its value, and the sizes a
//! frame is held to -- a region at a codec's reduction, the fit of a
//! picture into a box and the least frame that fills the box either way
//! round -- keep their promises: property tests of the framing, and a case
//! for each refusal.

use std::num::NonZeroU16;

use atomos_picture::protocol::{
    self, Colour, Dropped, FRAME_LENGTH, Format, Header, LONGEST_MESSAGE, LONGEST_METADATA, MAGIC,
    METADATA_HEADER_LENGTH, Malformed, Message, Pixels, REDUCTIONS, REFUSED_LENGTH, REQUEST_LENGTH,
    Refusal, Request, Sides, Size,
};
use atomos_raster::{
    Alpha, Channels, ChromaLocation, CodePoints, ColourPrimaries, LONGEST_SIDE, Layout,
    MOST_PIXELS, MatrixCoefficients, Planar, Refused, Region, Sample, SampleRange, Significant,
    Subsampling, TransferCharacteristics, bounded,
};
use proptest::collection::vec;
use proptest::prelude::{Just, Strategy, any, prop_assert, prop_assert_eq, prop_oneof, proptest};
use proptest::sample::select;

/// Finished pixels in the picture's own space.
const NATIVE: Pixels = Pixels::Finished(Colour::Native);

/// Any space finished pixels may be asked in: the picture's own, or the
/// code points of any specified primaries and transfer, R'G'B' in full
/// range.
fn colours() -> impl Strategy<Value = Colour> {
    let primaries: Vec<ColourPrimaries> = ColourPrimaries::ALL
        .into_iter()
        .filter(|&primaries| primaries != ColourPrimaries::Unspecified)
        .collect();
    let transfers: Vec<TransferCharacteristics> = TransferCharacteristics::ALL
        .into_iter()
        .filter(|&transfer| transfer != TransferCharacteristics::Unspecified)
        .collect();
    prop_oneof![
        Just(Colour::Native),
        (select(primaries), select(transfers)).prop_map(|(primaries, transfer)| {
            Colour::Into(CodePoints {
                primaries,
                transfer,
                matrix: MatrixCoefficients::Identity,
                range: SampleRange::Full,
            })
        }),
    ]
}

/// Any pixels a request may ask for.
fn pixels() -> impl Strategy<Value = Pixels> {
    prop_oneof![colours().prop_map(Pixels::Finished), Just(Pixels::Planes)]
}

/// Any region with a pixel within a picture of `width` by `height`, each
/// at least one.
fn regions_within(width: u32, height: u32) -> impl Strategy<Value = Region> {
    (0..width, 0..height).prop_flat_map(move |(x, y)| {
        (1..=width - x, 1..=height - y).prop_map(move |(region_width, region_height)| Region {
            x,
            y,
            width: region_width,
            height: region_height,
        })
    })
}

/// Any request: a box or the whole picture, of any pixels, of a region or
/// of all of it, bounded to the most its decode may hold or not.
fn requests() -> impl Strategy<Value = Request> {
    let sizes = prop_oneof![
        (1..=LONGEST_SIDE, 1..=LONGEST_SIDE)
            .prop_map(|(width, height)| Size::Fitted { width, height }),
        Just(Size::Whole),
    ];
    let regions = proptest::option::of(regions_within(LONGEST_SIDE, LONGEST_SIDE));
    let most = proptest::option::of(1..=u16::MAX);
    (sizes, pixels(), regions, most).prop_map(|(size, pixels, region, most)| {
        let request = match size {
            Size::Fitted { width, height } => Request::fitted(width, height, pixels),
            Size::Whole => Request::whole(pixels),
        }
        .expect("a request in bounds");
        let request = match region {
            Some(region) => request.of_region(region).expect("a region in bounds"),
            None => request,
        };
        most.and_then(NonZeroU16::new)
            .map_or(request, |most| request.holding_at_most(most))
    })
}

/// Any size a picture may be stored at: small ones often, its sides up to
/// `LONGEST_SIDE` and its pixels up to `MOST_PIXELS`.
fn stored_sizes() -> impl Strategy<Value = (u32, u32)> {
    prop_oneof![1..=16_u32, 1..=LONGEST_SIDE].prop_flat_map(|width| {
        let most = u32::try_from((MOST_PIXELS / u64::from(width)).min(u64::from(LONGEST_SIDE)))
            .expect("a side");
        (Just(width), prop_oneof![1..=16_u32, 1..=most])
    })
}

/// Any layout a frame may have: each order of grey and colour, and planes
/// at each subsampling and siting, with an alpha plane or without.
fn layouts() -> impl Strategy<Value = Layout> {
    prop_oneof![
        select(Channels::ORDERS.to_vec()).prop_map(Layout::Interleaved),
        (
            select(Subsampling::ALL.to_vec()),
            select(ChromaLocation::ALL.to_vec()),
            any::<bool>()
        )
            .prop_map(|(subsampling, siting, alpha)| Layout::Planar(Planar {
                subsampling,
                siting,
                alpha
            })),
    ]
}

/// Any sample: eight bits, sixteen of 9 to 16 significant bits, and both
/// floats.
fn samples() -> impl Strategy<Value = Sample> {
    prop_oneof![
        Just(Sample::U8),
        (Significant::FEWEST..=Significant::MOST)
            .prop_map(|bits| Sample::U16(Significant::new(bits).expect("9 to 16 bits"))),
        Just(Sample::F16),
        Just(Sample::F32),
    ]
}

/// Any four code points H.273 defines.
fn code_points() -> impl Strategy<Value = CodePoints> {
    (
        select(ColourPrimaries::ALL.to_vec()),
        select(TransferCharacteristics::ALL.to_vec()),
        select(MatrixCoefficients::ALL.to_vec()),
        any::<bool>(),
    )
        .prop_map(|(primaries, transfer, matrix, full)| CodePoints {
            primaries,
            transfer,
            matrix,
            range: SampleRange::from_flag(full),
        })
}

/// The alpha of a frame of `layout`: none where it has none, else
/// premultiplied or straight as `premultiplied` says.
fn alpha_of(layout: Layout, premultiplied: bool) -> Alpha {
    match (layout.has_alpha(), premultiplied) {
        (false, _) => Alpha::None,
        (true, true) => Alpha::Premultiplied,
        (true, false) => Alpha::Straight,
    }
}

/// `colour` as a frame of `layout` says it: grey and RGB interleaved by the
/// identity matrix, planes by any.
fn colour_of(layout: Layout, colour: CodePoints) -> CodePoints {
    match layout {
        Layout::Interleaved(_) => CodePoints {
            matrix: MatrixCoefficients::Identity,
            ..colour
        },
        Layout::Planar(_) => colour,
    }
}

/// Any header the helper may send, made valid rather than filtered: a
/// region within the stored picture, the frame its size at a reduction a
/// codec decodes at, its alpha its layout's and its colour one its layout
/// holds.
fn headers() -> impl Strategy<Value = Header> {
    (
        stored_sizes().prop_flat_map(|(stored_width, stored_height)| {
            (
                Just(stored_width),
                Just(stored_height),
                regions_within(stored_width, stored_height),
            )
        }),
        select(REDUCTIONS.to_vec()),
        layouts(),
        samples(),
        any::<bool>(),
        code_points(),
        select(Format::ALL.to_vec()),
        any::<bool>(),
        proptest::option::of(select(Dropped::ALL.to_vec())),
    )
        .prop_map(
            |(
                (stored_width, stored_height, region),
                reduction,
                layout,
                sample,
                premultiplied,
                colour,
                format,
                more_images,
                dropped,
            )| {
                let (width, height) = protocol::reduced(region, reduction);
                Header {
                    format,
                    stored_width,
                    stored_height,
                    region,
                    reduction,
                    width,
                    height,
                    layout,
                    sample,
                    alpha: alpha_of(layout, premultiplied),
                    colour: colour_of(layout, colour),
                    more_images,
                    dropped,
                }
            },
        )
}

/// Every refusal that carries no sides.
const BARE: [Refusal; 7] = [
    Refusal::Unreadable,
    Refusal::TooLarge,
    Refusal::Unsupported,
    Refusal::Corrupt,
    Refusal::Colour,
    Refusal::Memory,
    Refusal::Region,
];

/// Any sides of a picture within the protocol's longest side.
fn sides_within() -> impl Strategy<Value = Sides> {
    (1..=LONGEST_SIDE, 1..=LONGEST_SIDE).prop_map(|(width, height)| Sides { width, height })
}

/// Any refusal the helper may say: each kind, a side too long with a side
/// past 65,535, too many pixels with sides within it or none.
fn refusals() -> impl Strategy<Value = Refusal> {
    prop_oneof![
        select(BARE.to_vec()),
        (LONGEST_SIDE + 1..=u32::MAX, 1..=u32::MAX, any::<bool>()).prop_map(
            |(long, other, wide)| {
                Refusal::SideTooLong(if wide {
                    Sides {
                        width: long,
                        height: other,
                    }
                } else {
                    Sides {
                        width: other,
                        height: long,
                    }
                })
            }
        ),
        proptest::option::of(sides_within()).prop_map(Refusal::TooManyPixels),
    ]
}

/// Any message the helper may send.
fn messages() -> impl Strategy<Value = Message> {
    prop_oneof![
        vec(any::<u8>(), 0..=256).prop_map(Message::Metadata),
        headers().prop_map(Message::Frame),
        refusals().prop_map(Message::Refused),
    ]
}

/// Any bytes, and any of a request's length after the magic.
fn request_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        vec(any::<u8>(), 0..=40),
        vec(any::<u8>(), REQUEST_LENGTH - MAGIC.len())
            .prop_map(|rest| [MAGIC.as_slice(), &rest].concat()),
    ]
}

/// Any bytes, and any after the magic and a tag that names a message.
fn message_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        vec(any::<u8>(), 0..=64),
        (1..=3_u8, vec(any::<u8>(), 0..=FRAME_LENGTH)).prop_map(|(tag, rest)| [
            MAGIC.as_slice(),
            &[tag],
            &rest
        ]
        .concat()),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-FORMAT-44. Technique: property. Oracle: relation (a
    /// round trip): any request -- a box or the whole picture, any pixels,
    /// a region or none -- is written in the request's length and reads
    /// back as itself.
    #[test]
    fn a_request_written_reads_back_as_itself(request in requests()) {
        let bytes = request.bytes();
        prop_assert_eq!(bytes.len(), REQUEST_LENGTH);
        prop_assert_eq!(Request::read(&bytes), Ok(request));
    }

    /// Verifies: REQ-FORMAT-44. Technique: property over arbitrary bytes,
    /// the magic first among them. Oracle: relation: the reader never
    /// panics, and a request it reads is written as the bytes it read.
    #[test]
    fn any_bytes_read_as_a_request_are_one_written_as_they_were_or_refused(
        bytes in request_bytes()
    ) {
        if let Ok(request) = Request::read(&bytes) {
            prop_assert_eq!(request.bytes().to_vec(), bytes);
        }
    }

    /// Verifies: REQ-FORMAT-44. Technique: property. Oracle: relation (a
    /// round trip): any message -- any metadata block, any valid frame
    /// header, any refusal -- is at most the longest message and reads back
    /// as itself; a frame's form is one a raster has.
    #[test]
    fn a_message_written_reads_back_as_itself(message in messages()) {
        if let Message::Frame(header) = &message {
            prop_assert_eq!(header.form().checked(), Ok(()));
        }
        let bytes = message.bytes();
        prop_assert!(bytes.len() <= LONGEST_MESSAGE);
        prop_assert_eq!(protocol::read(&bytes), Ok(message));
    }

    /// Verifies: REQ-FORMAT-44. Technique: property over arbitrary bytes,
    /// the magic and a tag first among them. Oracle: relation: the reader
    /// never panics, and a message it reads is written as the bytes it
    /// read.
    #[test]
    fn any_bytes_read_as_a_message_are_one_written_as_they_were_or_refused(
        bytes in message_bytes()
    ) {
        if let Ok(message) = protocol::read(&bytes) {
            prop_assert_eq!(message.bytes(), bytes);
        }
    }

    /// Verifies: REQ-FORMAT-44. Technique: property -- one byte of a valid
    /// frame's message changed to any value. Oracle: specification (the
    /// header's bounds): a header read is stored within the bounds, its
    /// region within the picture, its reduction one a codec decodes at, its
    /// size its region's at it, its form a raster's and its length its
    /// planes packed.
    #[test]
    fn a_frame_header_with_any_byte_changed_reads_in_bounds_or_is_refused(
        header in headers(),
        at in 0..FRAME_LENGTH,
        byte in any::<u8>(),
    ) {
        let mut bytes = Message::Frame(header).bytes();
        bytes[at] = byte;
        if let Ok(Message::Frame(read)) = protocol::read(&bytes) {
            prop_assert!(bounded(read.stored_width, read.stored_height));
            prop_assert!(read.region.within(read.stored_width, read.stored_height));
            prop_assert!(REDUCTIONS.contains(&read.reduction));
            prop_assert_eq!(
                (read.width, read.height),
                protocol::reduced(read.region, read.reduction)
            );
            prop_assert_eq!(read.form().checked(), Ok(()));
            let packed = read
                .form()
                .packed_length()
                .map(|length| u64::try_from(length).expect("a length"));
            prop_assert_eq!(Some(read.length()), packed);
        }
    }

    /// Verifies: REQ-FORMAT-45. Technique: property. Oracle: specification
    /// (`protocol::fitted`'s promise): a fit lies in its box and its
    /// picture, is the picture where it fits, else has one side the box's
    /// and the other within a pixel of the picture's proportion, and fits
    /// itself.
    #[test]
    fn a_fit_lies_in_its_box_and_its_picture_and_keeps_its_proportions(
        width in 1..=LONGEST_SIDE,
        height in 1..=LONGEST_SIDE,
        box_width in 1..=LONGEST_SIDE,
        box_height in 1..=LONGEST_SIDE,
    ) {
        let (fit_width, fit_height) = protocol::fitted(width, height, box_width, box_height);
        prop_assert!((1..=box_width.min(width)).contains(&fit_width));
        prop_assert!((1..=box_height.min(height)).contains(&fit_height));
        if (fit_width, fit_height) != (width, height) {
            // One side is the box's, and the other within a pixel of the
            // picture's proportion.
            prop_assert!(fit_width == box_width || fit_height == box_height);
            let exact_height = f64::from(fit_width) * f64::from(height) / f64::from(width);
            let exact_width = f64::from(fit_height) * f64::from(width) / f64::from(height);
            prop_assert!(
                (f64::from(fit_height) - exact_height).abs() <= 1.0
                    || (f64::from(fit_width) - exact_width).abs() <= 1.0
            );
        }
        // A fit fits itself.
        prop_assert_eq!(
            protocol::fitted(fit_width, fit_height, box_width, box_height),
            (fit_width, fit_height)
        );
    }

    /// Verifies: REQ-FORMAT-45. Technique: property. Oracle: relation: the
    /// least frame is, side by side, the larger of the fit into the box and
    /// the fit into the box turned, so it holds both; it is the same for
    /// the box turned, and never larger than the picture.
    #[test]
    fn a_least_frame_is_the_larger_fit_into_the_box_and_into_the_box_turned(
        width in 1..=LONGEST_SIDE,
        height in 1..=LONGEST_SIDE,
        box_width in 1..=LONGEST_SIDE,
        box_height in 1..=LONGEST_SIDE,
    ) {
        let along = protocol::fitted(width, height, box_width, box_height);
        let across = protocol::fitted(width, height, box_height, box_width);
        let least = protocol::least(width, height, box_width, box_height);
        prop_assert_eq!(least, (along.0.max(across.0), along.1.max(across.1)));
        prop_assert!(least.0 >= along.0 && least.0 >= across.0);
        prop_assert!(least.1 >= along.1 && least.1 >= across.1);
        prop_assert!(least.0 <= width && least.1 <= height);
        prop_assert_eq!(protocol::least(width, height, box_height, box_width), least);
    }

    /// Verifies: REQ-FORMAT-52. Technique: property. Oracle: specification
    /// (decision 0421 point 7, `protocol::reduced`): for any region within
    /// the longest sides and any reduction a codec decodes at, each side of
    /// the frame runs from its first pixel's reduced place, rounded down,
    /// to its end's, rounded up -- at least one, at most its own length and
    /// at most one more than its length reduced and rounded up -- and its
    /// origin is its first pixel's reduced place.
    #[test]
    fn a_region_reduced_is_the_reduced_pixels_it_touches(
        region in regions_within(LONGEST_SIDE, LONGEST_SIDE),
        reduction in select(REDUCTIONS.to_vec()),
    ) {
        let scale = u64::from(reduction);
        let (width, height) = protocol::reduced(region, reduction);
        let (x, y) = protocol::reduced_origin(region, reduction);
        for (reduced, start, length, origin) in [
            (width, region.x, region.width, x),
            (height, region.y, region.height, y),
        ] {
            let (reduced, start, length) =
                (u64::from(reduced), u64::from(start), u64::from(length));
            prop_assert_eq!(reduced, (start + length).div_ceil(scale) - start / scale);
            prop_assert!((1..=length).contains(&reduced));
            prop_assert!(reduced <= length.div_ceil(scale) + 1);
            prop_assert_eq!(u64::from(origin), start / scale);
        }
    }
}

/// The malformation of a length of `length` where `expected` is its kind's.
fn length(expected: usize, length: usize) -> Malformed {
    Malformed::Length { expected, length }
}

/// The malformation of a box of `width` by `height`.
fn boxed(width: u32, height: u32) -> Malformed {
    Malformed::Box { width, height }
}

/// The malformation of a region of `width` by `height` at `x`, `y`.
fn region(x: u32, y: u32, width: u32, height: u32) -> Malformed {
    Malformed::Region {
        x,
        y,
        width,
        height,
    }
}

/// The malformation of a code `code` of `field` that names none.
fn code(field: &'static str, code: u8) -> Malformed {
    Malformed::Code { field, code }
}

/// Verifies: REQ-FORMAT-44. Technique: syntax -- a valid request with one
/// field broken at a time, in the order the reader reads them, and each
/// constructor's refusals. Oracle: specification (`Request::read`'s
/// errors): each is refused with its own reason.
#[test]
fn a_request_of_each_malformation_is_refused_with_its_reason() {
    let good = Request::fitted(10, 20, NATIVE).expect("a box").bytes();
    let changed = |at: usize, bytes: &[u8]| {
        let mut request = good;
        request[at..at + bytes.len()].copy_from_slice(bytes);
        request.to_vec()
    };
    let cases: Vec<(Vec<u8>, Malformed)> = vec![
        (Vec::new(), length(REQUEST_LENGTH, 0)),
        (good[..15].to_vec(), length(REQUEST_LENGTH, 15)),
        ([good.as_slice(), &[0]].concat(), length(REQUEST_LENGTH, 35)),
        (changed(0, b"X"), Malformed::Magic),
        (changed(5, &[0]), Malformed::Pixels { pixels: 0 }),
        (changed(5, &[4]), Malformed::Pixels { pixels: 4 }),
        // A space beside the picture's own, or beside planes.
        (changed(6, &[1]), Malformed::Colour),
        (changed(5, &[3, 0, 13]), Malformed::Colour),
        // Primaries or a transfer H.273 reserves, or one unspecified.
        (changed(5, &[2, 0, 13]), Malformed::Colour),
        (changed(5, &[2, 1, 3]), Malformed::Colour),
        (changed(5, &[2, 2, 13]), Malformed::Colour),
        (changed(5, &[2, 1, 2]), Malformed::Colour),
        (changed(4, &[0]), Malformed::Kind { kind: 0 }),
        (changed(4, &[9]), Malformed::Kind { kind: 9 }),
        (changed(8, &0_u32.to_le_bytes()), boxed(0, 20)),
        (changed(12, &65_536_u32.to_le_bytes()), boxed(10, 65_536)),
        // The whole picture with a box beside it.
        (changed(4, &[2]), boxed(10, 20)),
        // A region without a pixel, and one past the longest side.
        (changed(28, &5_u32.to_le_bytes()), region(0, 0, 0, 5)),
        (changed(16, &1_u32.to_le_bytes()), region(1, 0, 0, 0)),
        (
            changed(16, &[LONGEST_SIDE, 0, 1, 1].map(u32::to_le_bytes).concat()),
            region(LONGEST_SIDE, 0, 1, 1),
        ),
    ];
    for (bytes, malformed) in cases {
        assert_eq!(Request::read(&bytes), Err(malformed), "{bytes:?}");
        assert_ne!(malformed.to_string(), "");
    }
    assert_eq!(
        Request::read(&good).map(Request::size),
        Ok(Size::Fitted {
            width: 10,
            height: 20
        })
    );
    // The bound's two bytes: a mebibyte, and nought for none.
    assert_eq!(
        Request::read(&changed(32, &[1, 0])).map(Request::most_bytes),
        Ok(Some(1 << 20))
    );
    assert_eq!(Request::read(&good).map(Request::most_bytes), Ok(None));
    assert_eq!(Request::fitted(0, 1, NATIVE), Err(boxed(0, 1)));
    assert_eq!(
        Request::fitted(1, LONGEST_SIDE + 1, NATIVE),
        Err(boxed(1, LONGEST_SIDE + 1))
    );
    // Finished pixels are R'G'B' or grey in full range, of a space said.
    for asked in [
        CodePoints {
            matrix: MatrixCoefficients::Bt709,
            ..CodePoints::SRGB
        },
        CodePoints {
            range: SampleRange::Limited,
            ..CodePoints::SRGB
        },
        CodePoints {
            primaries: ColourPrimaries::Unspecified,
            ..CodePoints::SRGB
        },
        CodePoints {
            transfer: TransferCharacteristics::Unspecified,
            ..CodePoints::SRGB
        },
    ] {
        let pixels = Pixels::Finished(Colour::Into(asked));
        assert_eq!(Request::whole(pixels), Err(Malformed::Colour), "{asked:?}");
    }
    let whole = Request::whole(Pixels::Planes).expect("planes");
    assert_eq!(
        whole.of_region(Region::whole(0, 1)),
        Err(region(0, 0, 0, 1))
    );
    assert_eq!(
        whole.of_region(Region {
            x: u32::MAX,
            y: 0,
            width: 1,
            height: 1
        }),
        Err(region(u32::MAX, 0, 1, 1))
    );
}

/// The header the frames of the cases are made of: a JPEG stored at 16 by
/// 12, the region of 10 by 7 at 3, 2 decoded at a half -- the reduced
/// columns 1 to 6 and rows 1 to 4, 6 by 4 -- in RGB of eight bits, sRGB.
fn header() -> Header {
    Header {
        format: Format::Jpeg,
        stored_width: 16,
        stored_height: 12,
        region: Region {
            x: 3,
            y: 2,
            width: 10,
            height: 7,
        },
        reduction: 2,
        width: 6,
        height: 4,
        layout: Layout::Interleaved(Channels::Rgb),
        sample: Sample::U8,
        alpha: Alpha::None,
        colour: CodePoints::SRGB,
        more_images: false,
        dropped: None,
    }
}

/// The header of the cases with `layout`, `sample` and `alpha`.
fn header_of(layout: Layout, sample: Sample, alpha: Alpha) -> Header {
    Header {
        layout,
        sample,
        alpha,
        ..header()
    }
}

/// The frame's message of [`header`] with the bytes at `at` set to
/// `bytes`.
fn frame_with(at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut message = Message::Frame(header()).bytes();
    message[at..at + bytes.len()].copy_from_slice(bytes);
    message
}

/// Verifies: REQ-FORMAT-44 and REQ-FORMAT-283. Technique: syntax -- each
/// malformation of a message's framing, then of a frame's header one field
/// at a time in the order the reader reads them; and partition of a
/// refusal's sides about each refusal's bounds: any beside a code that
/// carries none, a side too long within 65,535 or of nought, too many
/// pixels with a side past 65,535 or one side alone. Oracle: specification
/// (`protocol::read`'s errors): each is refused with its own reason, which
/// says something.
#[test]
fn a_message_of_each_malformation_is_refused_with_its_reason() {
    let frame = Message::Frame(header()).bytes();
    assert_eq!(protocol::read(&frame), Ok(Message::Frame(header())));
    let longest = [b"ATPI\x01".as_slice(), &vec![0; LONGEST_METADATA]].concat();
    assert_eq!(
        protocol::read(&longest),
        Ok(Message::Metadata(vec![0; LONGEST_METADATA]))
    );
    let mut cases: Vec<(Vec<u8>, Malformed)> = vec![
        (Vec::new(), Malformed::Magic),
        (b"ATP".to_vec(), Malformed::Magic),
        (b"XTPI\x01".to_vec(), Malformed::Magic),
        (b"ATPI".to_vec(), length(METADATA_HEADER_LENGTH, 4)),
        (b"ATPI\x00".to_vec(), Malformed::Tag { tag: 0 }),
        (b"ATPI\x09".to_vec(), Malformed::Tag { tag: 9 }),
        (
            [longest.as_slice(), &[0]].concat(),
            length(LONGEST_MESSAGE, LONGEST_MESSAGE + 1),
        ),
        (b"ATPI\x02".to_vec(), length(FRAME_LENGTH, 5)),
        (frame[..FRAME_LENGTH - 1].to_vec(), length(FRAME_LENGTH, 51)),
        ([frame.as_slice(), &[0]].concat(), length(FRAME_LENGTH, 53)),
        (b"ATPI\x03".to_vec(), length(REFUSED_LENGTH, 5)),
        (b"ATPI\x03\x01\x00".to_vec(), length(REFUSED_LENGTH, 7)),
        (refused(0, 0, 0), code("refusal", 0)),
        (refused(0x63, 0, 0), code("refusal", 0x63)),
    ];
    // Sides a refusal's code does not carry: any beside a refusal at no
    // bound, a side too long none of whose sides is past 65,535 or one of
    // whose sides is nought, too many pixels with a side past it or one
    // side alone.
    for (code, width, height) in [
        (2, 1, 1),
        (6, 0, 1),
        (10, 1, 0),
        (9, 65_535, 65_535),
        (9, 70_000, 0),
        (9, 0, 0),
        (5, 0, 7),
        (5, 70_000, 1),
    ] {
        cases.push((
            refused(code, width, height),
            Malformed::Sides {
                code,
                width,
                height,
            },
        ));
    }
    cases.extend(code_malformations());
    cases.extend(bound_malformations());
    cases.extend(form_malformations());
    for (bytes, malformed) in cases {
        assert_eq!(protocol::read(&bytes), Err(malformed), "{bytes:?}");
        assert_ne!(malformed.to_string(), "");
    }
}

/// A refusal's message of `code`, carrying `width` by `height`, as the
/// helper writes one: the magic, its tag, the code and the two sides
/// little-endian.
fn refused(code: u8, width: u32, height: u32) -> Vec<u8> {
    [
        b"ATPI\x03".as_slice(),
        &[code],
        &width.to_le_bytes(),
        &height.to_le_bytes(),
    ]
    .concat()
}

/// A frame's message of each code of its header that names none -- its
/// format, layout, sample, alpha and code points -- and of each flag that
/// is neither nought nor one, and the reason.
fn code_malformations() -> Vec<(Vec<u8>, Malformed)> {
    vec![
        (frame_with(5, &[0]), code("format", 0)),
        (frame_with(5, &[3]), code("format", 3)),
        // The layout's kind, an interleaved one's channels and its stray
        // bytes, which its kind's code names.
        (frame_with(6, &[0]), code("layout", 0)),
        (frame_with(6, &[3]), code("layout", 3)),
        (frame_with(7, &[0]), code("layout", 0)),
        (frame_with(7, &[9]), code("layout", 9)),
        (frame_with(8, &[1]), code("layout", 1)),
        (frame_with(9, &[1]), code("layout", 1)),
        // A planar one's subsampling, siting and alpha plane's flag.
        (frame_with(6, &[2, 0, 0, 0]), code("layout", 0)),
        (frame_with(6, &[2, 6, 0, 0]), code("layout", 6)),
        (frame_with(6, &[2, 1, 6, 0]), code("layout", 6)),
        (frame_with(6, &[2, 1, 0, 2]), Malformed::Flag { flag: 2 }),
        // The sample's kind, and its bits.
        (frame_with(10, &[0, 0]), code("sample", 0)),
        (frame_with(10, &[5, 0]), code("sample", 5)),
        (frame_with(10, &[1, 1]), code("sample", 1)),
        (frame_with(10, &[3, 16]), code("sample", 16)),
        (frame_with(10, &[2, 8]), code("sample", 8)),
        (frame_with(10, &[2, 17]), code("sample", 17)),
        (frame_with(12, &[3]), code("alpha", 3)),
        // Each of the four code points, a number H.273 reserves.
        (frame_with(13, &[0]), code("code point", 0)),
        (frame_with(14, &[3]), code("code point", 3)),
        (frame_with(15, &[3]), code("code point", 3)),
        (frame_with(16, &[2]), code("code point", 2)),
        (frame_with(17, &[2]), Malformed::Flag { flag: 2 }),
        (frame_with(51, &[3]), code("dropped part", 3)),
    ]
}

/// A frame's message of each size outside its bounds -- the stored
/// picture's, the region's, the reduction's and the frame's -- and the
/// reason.
fn bound_malformations() -> Vec<(Vec<u8>, Malformed)> {
    let words = |values: &[u32]| {
        values
            .iter()
            .copied()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<u8>>()
    };
    let stored = |width, height| Malformed::Stored { width, height };
    let frame = |width, height| Malformed::Frame { width, height };
    vec![
        (frame_with(18, &words(&[0])), stored(0, 12)),
        (
            frame_with(22, &words(&[LONGEST_SIDE + 1])),
            stored(16, LONGEST_SIDE + 1),
        ),
        // Each side within the bounds, and more pixels than they hold.
        (
            frame_with(18, &words(&[LONGEST_SIDE, LONGEST_SIDE])),
            stored(LONGEST_SIDE, LONGEST_SIDE),
        ),
        (frame_with(34, &words(&[0])), region(3, 2, 0, 7)),
        (frame_with(26, &words(&[7])), region(7, 2, 10, 7)),
        (
            frame_with(30, &words(&[u32::MAX])),
            region(3, u32::MAX, 10, 7),
        ),
        (frame_with(42, &[0]), Malformed::Reduction { reduction: 0 }),
        (frame_with(42, &[3]), Malformed::Reduction { reduction: 3 }),
        (
            frame_with(42, &[16]),
            Malformed::Reduction { reduction: 16 },
        ),
        (frame_with(43, &words(&[7])), frame(7, 4)),
        (frame_with(47, &words(&[0])), frame(6, 0)),
        // The region at its own scale, or another reduction than its size's.
        (frame_with(43, &words(&[10, 7])), frame(10, 7)),
        (frame_with(42, &[1]), frame(6, 4)),
    ]
}

/// A frame's message of each form no raster has -- an alpha against its
/// layout's, a colour its layout cannot be of -- and the reason; and a
/// planar frame of any matrix, which reads.
fn form_malformations() -> Vec<(Vec<u8>, Malformed)> {
    let mut planar = frame_with(6, &[2, 3, 0, 0]);
    planar[15] = MatrixCoefficients::Bt709.code();
    assert_eq!(
        protocol::read(&planar),
        Ok(Message::Frame(Header {
            colour: CodePoints {
                matrix: MatrixCoefficients::Bt709,
                ..CodePoints::SRGB
            },
            ..header_of(
                Layout::Planar(Planar {
                    subsampling: Subsampling::Chroma420,
                    siting: ChromaLocation::Left,
                    alpha: false,
                }),
                Sample::U8,
                Alpha::None,
            )
        }))
    );
    vec![
        // RGB with an alpha said; RGBA, and planes with an alpha plane,
        // with none said.
        (frame_with(12, &[1]), Malformed::Form(Refused::Alpha)),
        (frame_with(6, &[1, 5]), Malformed::Form(Refused::Alpha)),
        (
            frame_with(6, &[2, 3, 0, 1]),
            Malformed::Form(Refused::Alpha),
        ),
        // RGB said of a matrix other than the identity.
        (frame_with(15, &[1]), Malformed::Form(Refused::Colour)),
        (frame_with(15, &[2]), Malformed::Form(Refused::Colour)),
    ]
}

/// The code of the `at`th of a list, numbered from one.
fn nth(at: usize) -> u8 {
    u8::try_from(at + 1).expect("a code")
}

/// Whether the frame's message of `bytes` at `at` has `field`'s code name
/// its value: read, or refused for another reason than that code.
fn named(at: usize, bytes: &[u8], field: &str) -> bool {
    !matches!(
        protocol::read(&frame_with(at, bytes)),
        Err(Malformed::Code { field: refused, .. }) if refused == field
    )
}

/// Verifies: REQ-FORMAT-44. Technique: partition -- each code of a
/// request's kind and pixels, and every other byte. Oracle: specification
/// (`Request::bytes`: 1 a box, 2 the whole picture; 1 the picture's own
/// space, 2 a space by its primaries and transfer, 3 planes).
#[test]
fn every_code_of_a_request_names_its_value_and_no_other_code_names_one() {
    let native = Request::fitted(10, 20, NATIVE).expect("a box").bytes();
    assert_eq!(native[4..8], [1, 1, 0, 0]);
    let into = Pixels::Finished(Colour::Into(CodePoints::DISPLAY_P3));
    assert_eq!(
        Request::whole(into).expect("a space").bytes()[4..8],
        [2, 2, 12, 13]
    );
    let planes = Request::whole(Pixels::Planes).expect("planes").bytes();
    assert_eq!(planes[4..8], [2, 3, 0, 0]);
    for code in 0..=u8::MAX {
        let mut kind = native;
        kind[4] = code;
        let named = !matches!(Request::read(&kind), Err(Malformed::Kind { .. }));
        assert_eq!(named, (1..=2).contains(&code), "kind {code}");
        let mut pixels = native;
        pixels[5] = code;
        let named = !matches!(Request::read(&pixels), Err(Malformed::Pixels { .. }));
        assert_eq!(named, (1..=3).contains(&code), "pixels {code}");
    }
}

/// Verifies: REQ-FORMAT-44. Technique: partition -- each layout, and every
/// value of its kind's and channels' or subsampling's bytes and of a
/// siting's. Oracle: specification (`Message::bytes`: 1 and the channels'
/// code 1 to 8 in `Channels::ORDERS`' order, or 2, the subsampling's code
/// 1 to 5 in `Subsampling::ALL`'s order, the siting's H.273 number and the
/// alpha plane's flag).
#[test]
fn every_code_of_a_frames_layout_names_its_value_and_no_other_code_names_one() {
    for (at, channels) in Channels::ORDERS.into_iter().enumerate() {
        let layout = Layout::Interleaved(channels);
        let header = header_of(layout, Sample::U8, alpha_of(layout, false));
        let bytes = Message::Frame(header).bytes();
        assert_eq!(bytes[6..10], [1, nth(at), 0, 0], "{channels}");
        assert_eq!(protocol::read(&bytes), Ok(Message::Frame(header)));
    }
    for (at, subsampling) in Subsampling::ALL.into_iter().enumerate() {
        for siting in ChromaLocation::ALL {
            for alpha in [false, true] {
                let layout = Layout::Planar(Planar {
                    subsampling,
                    siting,
                    alpha,
                });
                let header = header_of(layout, Sample::U8, alpha_of(layout, true));
                let bytes = Message::Frame(header).bytes();
                let expected = [2, nth(at), siting.code(), u8::from(alpha)];
                assert_eq!(bytes[6..10], expected, "{layout}");
                assert_eq!(protocol::read(&bytes), Ok(Message::Frame(header)));
            }
        }
    }
    for kind in 0..=u8::MAX {
        for code in 0..=u8::MAX {
            let known = matches!((kind, code), (1, 1..=8) | (2, 1..=5));
            assert_eq!(
                named(6, &[kind, code, 0, 0], "layout"),
                known,
                "layout {kind}, {code}"
            );
        }
    }
    for siting in 0..=u8::MAX {
        assert_eq!(
            named(6, &[2, 1, siting, 0], "layout"),
            siting <= 5,
            "siting {siting}"
        );
    }
}

/// Verifies: REQ-FORMAT-44. Technique: partition -- each sample, alpha and
/// code point's place, and every value of the sample's two bytes and the
/// alpha's. Oracle: specification (`Message::bytes`: the sample 1 eight
/// bits, 2 sixteen and their significant bits, 3 and 4 floats; the alpha
/// 0 none, 1 straight, 2 premultiplied; the code points in `cICP`'s
/// order).
#[test]
fn every_code_of_a_frames_samples_names_its_value_and_no_other_code_names_one() {
    let rgb = Layout::Interleaved(Channels::Rgb);
    let mut samples = vec![
        (Sample::U8, [1, 0]),
        (Sample::F16, [3, 0]),
        (Sample::F32, [4, 0]),
    ];
    samples.extend((Significant::FEWEST..=Significant::MOST).map(|bits| {
        let significant = Significant::new(bits).expect("9 to 16 bits");
        (Sample::U16(significant), [2, bits])
    }));
    for (sample, codes) in samples {
        let header = header_of(rgb, sample, Alpha::None);
        let bytes = Message::Frame(header).bytes();
        assert_eq!(bytes[10..12], codes, "{sample}");
        assert_eq!(protocol::read(&bytes), Ok(Message::Frame(header)));
    }
    for kind in 0..=u8::MAX {
        for bits in 0..=u8::MAX {
            let known = matches!((kind, bits), (1 | 3 | 4, 0) | (2, 9..=16));
            assert_eq!(
                named(10, &[kind, bits], "sample"),
                known,
                "sample {kind}, {bits}"
            );
        }
    }
    let rgba = Layout::Interleaved(Channels::Rgba);
    for (layout, alpha, code) in [
        (rgb, Alpha::None, 0),
        (rgba, Alpha::Straight, 1),
        (rgba, Alpha::Premultiplied, 2),
    ] {
        let header = header_of(layout, Sample::U8, alpha);
        let bytes = Message::Frame(header).bytes();
        assert_eq!(bytes[12], code, "{alpha:?}");
        assert_eq!(protocol::read(&bytes), Ok(Message::Frame(header)));
    }
    for code in 0..=u8::MAX {
        assert_eq!(named(12, &[code], "alpha"), code <= 2, "alpha {code}");
    }
    let colour = CodePoints {
        primaries: ColourPrimaries::Bt2020,
        transfer: TransferCharacteristics::Pq,
        matrix: MatrixCoefficients::Identity,
        range: SampleRange::Limited,
    };
    let header = Header { colour, ..header() };
    let bytes = Message::Frame(header).bytes();
    assert_eq!(bytes[13..17], [9, 16, 0, 0]);
    assert_eq!(protocol::read(&bytes), Ok(Message::Frame(header)));
}

/// Verifies: REQ-FORMAT-44. Technique: partition -- each format, refusal
/// and part dropped, and every other code, code 1 among them. Oracle:
/// specification (a format's codes 1 and up, a refusal's 2 and up, a part
/// dropped's 1 and up with nought for none, in the order of the codes'
/// table in `protocol.rs`).
#[test]
fn every_code_of_a_format_and_a_refusal_names_its_value_and_no_other_code_names_one() {
    for (at, format) in Format::ALL.into_iter().enumerate() {
        assert_eq!(format.code(), nth(at));
        assert_eq!(Format::of_code(format.code()), Some(format));
    }
    assert_eq!(Format::ALL.map(Format::word), ["JPEG", "PNG"]);
    let carrying = [
        Refusal::TooManyPixels(None),
        Refusal::TooManyPixels(Some(Sides {
            width: 7,
            height: 9,
        })),
        Refusal::SideTooLong(Sides {
            width: LONGEST_SIDE + 1,
            height: 1,
        }),
    ];
    for refusal in BARE.into_iter().chain(carrying) {
        let sides = refusal.sides().unwrap_or(Sides {
            width: 0,
            height: 0,
        });
        assert_eq!(
            Refusal::of(refusal.code(), sides.width, sides.height),
            Ok(refusal)
        );
        assert_ne!(refusal.to_string(), "");
    }
    assert_eq!(
        BARE.map(Refusal::code),
        [2, 3, 4, 6, 7, 8, 10],
        "the codes of the refusals that carry no sides"
    );
    for dropped in Dropped::ALL {
        assert_eq!(Dropped::of_code(dropped.code()), Some(Some(dropped)));
    }
    assert_eq!(Dropped::of_code(0), Some(None));
    assert_eq!(Dropped::of_code(3), None);
    assert_eq!(
        Dropped::ALL.map(|dropped| dropped.to_string()),
        [
            "its ICC profile is longer than a profile may be",
            "its ICC profile's tag table asks more of its reading than a profile may",
        ]
    );
    // Code 1, a request refused, is none: a request that does not read
    // ends the helper's work unanswered (decision 0350). A side too long,
    // code 9, always carries its sides.
    for code in 0..=u8::MAX {
        let format = (1..=2).contains(&code);
        assert_eq!(Format::of_code(code).is_some(), format, "format {code}");
        assert_eq!(named(5, &[code], "format"), format, "format {code}");
        let refusal = (2..=10).contains(&code);
        assert_eq!(
            !matches!(Refusal::of(code, 0, 0), Err(Malformed::Code { .. })),
            refusal,
            "refusal {code}"
        );
        assert_eq!(
            protocol::read(&refused(code, 0, 0)).is_ok(),
            refusal && code != 9,
            "refusal {code}"
        );
        assert_eq!(
            named(51, &[code], "dropped part"),
            code <= 2,
            "dropped {code}"
        );
    }
}

/// Verifies: REQ-PAINT-9. Technique: decision table over the layouts --
/// interleaved with and without an alpha, planes at each kind of
/// subsampling of odd sides, with an alpha plane -- and the samples'
/// widths. Oracle: specification (the planes' sizes counted by hand, a
/// chroma plane's sides rounded up): a frame's length is its planes one
/// after another without padding.
#[test]
fn a_frames_length_is_its_planes_one_after_another_without_padding() {
    let sized = |layout: Layout, sample: Sample| Header {
        stored_width: 5,
        stored_height: 3,
        region: Region::whole(5, 3),
        reduction: 1,
        width: 5,
        height: 3,
        layout,
        sample,
        alpha: alpha_of(layout, false),
        ..header()
    };
    let planar = |subsampling: Subsampling, alpha: bool| {
        Layout::Planar(Planar {
            subsampling,
            siting: ChromaLocation::Left,
            alpha,
        })
    };
    let cases = [
        // Fifteen pixels of three bytes, and of four samples of two.
        (Layout::Interleaved(Channels::Rgb), Sample::U8, 45),
        (Layout::Interleaved(Channels::Rgba), Sample::U16_WHOLE, 120),
        // Fifteen luma samples and two chroma planes of 3 by 2, 3 by 3,
        // 2 by 3 and 5 by 2.
        (planar(Subsampling::Chroma420, false), Sample::U8, 27),
        (planar(Subsampling::Chroma422, false), Sample::U8, 33),
        (planar(Subsampling::Chroma411, false), Sample::U8, 27),
        (planar(Subsampling::Chroma440, false), Sample::F16, 70),
        // And an alpha plane as large as the luma's.
        (planar(Subsampling::Chroma420, true), Sample::F32, 168),
        (planar(Subsampling::Chroma444, true), Sample::U8, 60),
    ];
    for (layout, sample, length) in cases {
        let header = sized(layout, sample);
        assert_eq!(header.length(), length, "{layout}, {sample}");
        assert_eq!(
            protocol::read(&Message::Frame(header).bytes()),
            Ok(Message::Frame(header))
        );
    }
}

/// Verifies: REQ-FORMAT-44. Technique: partition. Oracle: specification
/// (PNG's signature and a JPEG's start of image and first marker).
#[test]
fn a_format_is_told_by_its_first_bytes() {
    assert_eq!(
        Format::of_signature(b"\x89PNG\r\n\x1a\n\0\0"),
        Some(Format::Png)
    );
    assert_eq!(
        Format::of_signature(b"\xff\xd8\xff\xe0"),
        Some(Format::Jpeg)
    );
    assert_eq!(Format::of_signature(b"\xff\xd8"), None);
    assert_eq!(Format::of_signature(b"GIF89a"), None);
}

/// Verifies: REQ-FORMAT-45. Technique: boundary -- a picture inside its
/// box, wider and higher than it, and one a pixel high. Oracle:
/// specification (the fits worked by hand), and a request says what it
/// asks for.
#[test]
fn a_fit_of_a_picture_inside_its_box_is_the_picture_and_one_outside_is_shrunk() {
    assert_eq!(protocol::fitted(800, 600, 1000, 1000), (800, 600));
    assert_eq!(protocol::fitted(6000, 4000, 2560, 1600), (2400, 1600));
    assert_eq!(protocol::fitted(4000, 6000, 2560, 1600), (1067, 1600));
    assert_eq!(protocol::fitted(LONGEST_SIDE, 1, 100, 100), (100, 1));
    let whole = Request::whole(NATIVE).expect("the whole picture");
    assert_eq!((whole.size(), whole.region()), (Size::Whole, None));
    let display_p3 = Pixels::Finished(Colour::Into(CodePoints::DISPLAY_P3));
    let asked = Region {
        x: 4,
        y: 2,
        width: 8,
        height: 6,
    };
    let request = Request::fitted(100, 50, display_p3)
        .and_then(|request| request.of_region(asked))
        .expect("a box of a region");
    assert_eq!(
        (request.size(), request.region(), request.pixels()),
        (
            Size::Fitted {
                width: 100,
                height: 50
            },
            Some(asked),
            display_p3
        )
    );
}

/// Verifies: REQ-FORMAT-45. Technique: boundary -- a picture inside its
/// box, a wide one and a high one in a wide box and the box turned.
/// Oracle: specification (the fits worked by hand): the least frame holds
/// the fit into the box and into the box turned.
#[test]
fn a_least_frame_holds_the_fit_into_the_box_and_into_the_box_turned() {
    assert_eq!(protocol::least(800, 600, 1000, 1000), (800, 600));
    // 2400 by 1600 into the box, 1600 by 1067 into the box turned.
    assert_eq!(protocol::least(6000, 4000, 2560, 1600), (2400, 1600));
    assert_eq!(protocol::least(6000, 4000, 1600, 2560), (2400, 1600));
    // 1067 by 1600 into the box, 1600 by 2400 into the box turned.
    assert_eq!(protocol::least(4000, 6000, 2560, 1600), (1600, 2400));
}

/// Verifies: REQ-FORMAT-52. Technique: boundary -- every region of 1 to 23
/// pixels starting at 0 to 23, at each reduction. Oracle: specification:
/// the reduced columns its pixels lie in, counted one by one.
#[test]
fn a_region_reduced_counts_the_reduced_columns_it_touches() {
    for reduction in REDUCTIONS {
        let scale = u32::from(reduction);
        for start in 0..24 {
            for length in 1..24 {
                let mut columns: Vec<u32> = (start..start + length)
                    .map(|column| column / scale)
                    .collect();
                columns.dedup();
                let touched = u32::try_from(columns.len()).expect("a few columns");
                let region = Region {
                    x: start,
                    y: start,
                    width: length,
                    height: length,
                };
                let case = format!("{length} from {start} at 1 in {reduction}");
                assert_eq!(
                    protocol::reduced(region, reduction),
                    (touched, touched),
                    "{case}"
                );
                let first = columns.first().copied().expect("a column");
                assert_eq!(
                    protocol::reduced_origin(region, reduction),
                    (first, first),
                    "{case}"
                );
            }
        }
    }
    assert_eq!(protocol::reduced(Region::whole(4000, 3000), 8), (500, 375));
    assert_eq!(protocol::reduced(Region::whole(4001, 3001), 8), (501, 376));
    assert_eq!(protocol::reduced(header().region, 2), (6, 4));
}
