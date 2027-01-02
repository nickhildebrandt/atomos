// SPDX-License-Identifier: GPL-3.0-or-later

//! The decode helper's protocol: every request and message written reads
//! back as itself, every input reads or is refused without a panic, every
//! malformation names itself, and the fit of a frame into a box keeps its
//! promises -- property tests of the framing, and a case for each
//! refusal.

use std::num::NonZeroU16;

use atomos_picture::protocol::{
    self, Colour, Dropped, FRAME_LENGTH, Format, Header, LONGEST_MESSAGE, LONGEST_METADATA,
    METADATA_HEADER_LENGTH, Malformed, MemoryFormat, Message, REFUSED_LENGTH, REQUEST_LENGTH,
    Refusal, Request, Sides, Size, Space,
};
use proptest::prelude::{Just, Strategy, any, prop_assert, prop_assert_eq, prop_oneof, proptest};
use proptest::sample::select;

/// Any colour a request may ask for.
fn colours() -> impl Strategy<Value = Colour> {
    prop_oneof![
        Just(Colour::Native),
        select(Space::ALL.to_vec()).prop_map(Colour::Into)
    ]
}

/// Any request, bounded to the most its decode may hold or not.
fn requests() -> impl Strategy<Value = Request> {
    let sized = prop_oneof![
        (1..=65_535_u32, 1..=65_535_u32, colours()).prop_map(|(width, height, colour)| {
            Request::fitted(width, height, colour).expect("a box in bounds")
        }),
        colours().prop_map(Request::whole),
    ];
    (sized, proptest::option::of(1..=u16::MAX)).prop_map(|(request, most)| {
        most.and_then(NonZeroU16::new)
            .map_or(request, |most| request.holding_at_most(most))
    })
}

/// Any header within the protocol's bounds.
fn headers() -> impl Strategy<Value = Header> {
    (1..=65_535_u32, 1..=4_096_u32)
        .prop_flat_map(|(stored_width, stored_height)| {
            (
                Just(stored_width),
                Just(stored_height),
                1..=stored_width,
                1..=stored_height,
                select(MemoryFormat::ALL.to_vec()),
                select(Space::ALL.to_vec()),
                select(Format::ALL.to_vec()),
                any::<bool>(),
                proptest::option::of(select(Dropped::ALL.to_vec())),
            )
        })
        .prop_map(
            |(
                stored_width,
                stored_height,
                width,
                height,
                memory,
                space,
                format,
                more_images,
                dropped,
            )| {
                Header {
                    format,
                    stored_width,
                    stored_height,
                    width,
                    height,
                    stride: width * u32::try_from(memory.pixel_bytes()).expect("a few bytes"),
                    memory,
                    space,
                    more_images,
                    dropped,
                }
            },
        )
}

/// Any sides of a picture within the protocol's longest side.
fn sides_within() -> impl Strategy<Value = Sides> {
    (1..=65_535_u32, 1..=65_535_u32).prop_map(|(width, height)| Sides { width, height })
}

/// Any refusal the helper may say: each kind, a side too long with a side
/// past 65,535, too many pixels with sides within it or none.
fn refusals() -> impl Strategy<Value = Refusal> {
    prop_oneof![
        select(vec![
            Refusal::Unreadable,
            Refusal::TooLarge,
            Refusal::Unsupported,
            Refusal::Corrupt,
            Refusal::Colour,
            Refusal::Memory,
        ]),
        (65_536..=u32::MAX, 1..=u32::MAX, any::<bool>()).prop_map(|(long, other, wide)| {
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
        }),
        proptest::option::of(sides_within()).prop_map(Refusal::TooManyPixels),
    ]
}

/// Any message the helper may send.
fn messages() -> impl Strategy<Value = Message> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..=256).prop_map(Message::Metadata),
        headers().prop_map(Message::Frame),
        refusals().prop_map(Message::Refused),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_request_written_reads_back_as_itself(request in requests()) {
        let bytes = request.bytes();
        prop_assert_eq!(bytes.len(), REQUEST_LENGTH);
        prop_assert_eq!(Request::read(&bytes), Ok(request));
    }

    #[test]
    fn any_bytes_read_as_a_request_are_one_written_as_they_were_or_refused(
        bytes in proptest::collection::vec(any::<u8>(), 0..=24)
    ) {
        if let Ok(request) = Request::read(&bytes) {
            prop_assert_eq!(request.bytes().to_vec(), bytes);
        }
    }

    #[test]
    fn a_message_written_reads_back_as_itself(message in messages()) {
        let bytes = message.bytes();
        prop_assert!(bytes.len() <= LONGEST_MESSAGE);
        prop_assert_eq!(protocol::read(&bytes), Ok(message));
    }

    #[test]
    fn any_bytes_read_as_a_message_are_one_written_as_they_were_or_refused(
        bytes in proptest::collection::vec(any::<u8>(), 0..=64)
    ) {
        if let Ok(message) = protocol::read(&bytes) {
            prop_assert_eq!(message.bytes(), bytes);
        }
    }

    #[test]
    fn a_frame_header_with_any_byte_changed_reads_in_bounds_or_is_refused(
        header in headers(),
        at in 0..FRAME_LENGTH,
        byte in any::<u8>(),
    ) {
        let mut bytes = Message::Frame(header).bytes();
        bytes[at] = byte;
        if let Ok(Message::Frame(read)) = protocol::read(&bytes) {
            prop_assert!((1..=read.stored_width).contains(&read.width));
            prop_assert!((1..=read.stored_height).contains(&read.height));
            prop_assert_eq!(
                u64::from(read.stride),
                u64::from(read.width) * read.memory.pixel_bytes() as u64
            );
            prop_assert!(
                u64::from(read.stored_width) * u64::from(read.stored_height) <= protocol::MOST_PIXELS
            );
        }
    }

    #[test]
    fn a_fit_lies_in_its_box_and_its_picture_and_keeps_its_proportions(
        width in 1..=65_535_u32,
        height in 1..=65_535_u32,
        box_width in 1..=65_535_u32,
        box_height in 1..=65_535_u32,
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
}

#[test]
fn a_request_of_each_malformation_is_refused_with_its_reason() {
    let good = Request::fitted(10, 20, Colour::Native)
        .expect("a box")
        .bytes();
    let changed = |at: usize, byte: u8| {
        let mut bytes = good;
        bytes[at] = byte;
        bytes
    };
    assert_eq!(
        Request::read(&good[..15]),
        Err(Malformed::Length {
            expected: REQUEST_LENGTH,
            length: 15
        })
    );
    assert_eq!(Request::read(&changed(0, b'X')), Err(Malformed::Magic));
    assert_eq!(
        Request::read(&changed(4, 9)),
        Err(Malformed::Kind { kind: 9 })
    );
    assert_eq!(
        Request::read(&changed(5, 9)),
        Err(Malformed::Colour { code: 9 })
    );
    // The bound's two bytes: a mebibyte, and nought for none.
    assert_eq!(
        Request::read(&changed(6, 1)).map(Request::most_bytes),
        Ok(Some(1 << 20))
    );
    assert_eq!(Request::read(&good).map(Request::most_bytes), Ok(None));
    assert_eq!(
        Request::read(&changed(8, 0)),
        Err(Malformed::Box {
            width: 0,
            height: 20
        })
    );
    assert_eq!(
        Request::read(&good).map(Request::size),
        Ok(Size::Fitted {
            width: 10,
            height: 20
        })
    );
    // The whole picture with a box beside it.
    let mut whole = Request::whole(Colour::Native).bytes();
    whole[8] = 1;
    assert_eq!(
        Request::read(&whole),
        Err(Malformed::Box {
            width: 1,
            height: 0
        })
    );
    assert_eq!(
        Request::fitted(0, 1, Colour::Native),
        Err(Malformed::Box {
            width: 0,
            height: 1
        })
    );
    assert_eq!(
        Request::fitted(1, 65_536, Colour::Native),
        Err(Malformed::Box {
            width: 1,
            height: 65_536
        })
    );
}

/// A frame header's message with the bytes at `at` set to `bytes`.
fn frame_with(at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut message = Message::Frame(Header {
        format: Format::Jpeg,
        stored_width: 8,
        stored_height: 6,
        width: 4,
        height: 3,
        stride: 12,
        memory: MemoryFormat::R8g8b8,
        space: Space::Srgb,
        more_images: false,
        dropped: None,
    })
    .bytes();
    message[at..at + bytes.len()].copy_from_slice(bytes);
    message
}

/// Verifies: REQ-FORMAT-44 and REQ-FORMAT-283: the reader of the helper's
/// answers names the first malformation of each message, the sides of a
/// refusal among them. Technique: partition, one message of each
/// malformation, and the sides about each refusal's bounds: any beside a
/// code that carries none, a side too long within 65,535 or of nought, too
/// many pixels with a side past 65,535 or one side alone. Oracle: the
/// malformation the protocol's layout names for the bytes the test wrote.
#[test]
fn a_message_of_each_malformation_is_refused_with_its_reason() {
    let mut cases: Vec<(Vec<u8>, Malformed)> = vec![
        (b"ATP".to_vec(), Malformed::Magic),
        (b"XTPI\x01".to_vec(), Malformed::Magic),
        (
            b"ATPI".to_vec(),
            Malformed::Length {
                expected: METADATA_HEADER_LENGTH,
                length: 4,
            },
        ),
        (b"ATPI\x09".to_vec(), Malformed::Tag { tag: 9 }),
        (
            [b"ATPI\x01".as_slice(), &vec![0; LONGEST_METADATA + 1]].concat(),
            Malformed::Length {
                expected: LONGEST_MESSAGE,
                length: LONGEST_MESSAGE + 1,
            },
        ),
        (
            b"ATPI\x02".to_vec(),
            Malformed::Length {
                expected: FRAME_LENGTH,
                length: 5,
            },
        ),
        (
            b"ATPI\x03".to_vec(),
            Malformed::Length {
                expected: REFUSED_LENGTH,
                length: 5,
            },
        ),
        (refused(0x63, 0, 0), Malformed::Refusal { code: 0x63 }),
    ];
    // Sides a refusal's code does not carry: any beside a refusal at no
    // bound, a side too long none of whose sides is past 65,535 or one of
    // whose sides is nought, too many pixels with a side past it or one
    // side alone.
    for (code, width, height) in [
        (2, 1, 1),
        (6, 0, 1),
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
    cases.extend(frame_malformations());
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

/// A frame's message of each malformation of its header, and the reason.
fn frame_malformations() -> Vec<(Vec<u8>, Malformed)> {
    vec![
        (
            frame_with(5, &[9]),
            Malformed::Code {
                field: "format",
                code: 9,
            },
        ),
        (
            frame_with(6, &[0]),
            Malformed::Code {
                field: "memory format",
                code: 0,
            },
        ),
        (
            frame_with(7, &[4]),
            Malformed::Code {
                field: "space",
                code: 4,
            },
        ),
        (frame_with(8, &[2]), Malformed::Flag { flag: 2 }),
        (
            frame_with(9, &0_u32.to_le_bytes()),
            Malformed::Stored {
                width: 0,
                height: 6,
            },
        ),
        (
            frame_with(13, &65_536_u32.to_le_bytes()),
            Malformed::Stored {
                width: 8,
                height: 65_536,
            },
        ),
        (
            frame_with(
                9,
                &[65_535_u32.to_le_bytes(), 65_535_u32.to_le_bytes()].concat(),
            ),
            Malformed::Stored {
                width: 65_535,
                height: 65_535,
            },
        ),
        (
            frame_with(17, &9_u32.to_le_bytes()),
            Malformed::Frame {
                width: 9,
                height: 3,
            },
        ),
        (
            frame_with(21, &0_u32.to_le_bytes()),
            Malformed::Frame {
                width: 4,
                height: 0,
            },
        ),
        (
            frame_with(25, &13_u32.to_le_bytes()),
            Malformed::Stride {
                stride: 13,
                width: 4,
            },
        ),
        (
            frame_with(29, &[3]),
            Malformed::Code {
                field: "dropped part",
                code: 3,
            },
        ),
    ]
}

/// Verifies: REQ-FORMAT-44: every code of the protocol reads back as the
/// value that wrote it, and the codes between and beyond read as none.
/// Technique: partition of each code's values and the codes around them,
/// code 1 among them. Oracle: the codes' table in `protocol.rs`, round trip
/// of each value.
#[test]
fn every_code_names_its_value_and_no_other_code_names_one() {
    for format in Format::ALL {
        assert_eq!(Format::of_code(format.code()), Some(format));
    }
    for memory in MemoryFormat::ALL {
        assert_eq!(MemoryFormat::of_code(memory.code()), Some(memory));
        assert_eq!(
            MemoryFormat::of(memory.channels(), memory.sixteen_bits()),
            Some(memory)
        );
    }
    for space in Space::ALL {
        assert_eq!(Space::of_code(space.code()), Some(space));
        assert_eq!(Colour::of_code(space.code()), Some(Colour::Into(space)));
    }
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
    assert_eq!(Format::ALL.map(Format::word), ["JPEG", "PNG"]);
    assert_eq!(Colour::of_code(0), Some(Colour::Native));
    assert_eq!(Colour::Native.code(), 0);
    // Code 1, a request refused, is none: a request that does not read
    // ends the helper's work unanswered (decision 0350).
    assert_eq!(Refusal::of(1, 0, 0), Err(Malformed::Refusal { code: 1 }));
    let mut refused = Message::Refused(Refusal::Unreadable).bytes();
    refused[5] = 1;
    assert!(protocol::read(&refused).is_err(), "{refused:?}");
    for code in [0, 9, 255] {
        assert_eq!(Format::of_code(code), None);
        assert_eq!(MemoryFormat::of_code(code), None);
        assert_eq!(Space::of_code(code), None);
    }
    for code in [0, 1, 10, 255] {
        assert_eq!(Refusal::of(code, 0, 0), Err(Malformed::Refusal { code }));
    }
    assert_eq!(Colour::of_code(4), None);
    assert_eq!(MemoryFormat::of(5, false), None);
}

#[test]
fn a_memory_format_says_its_samples() {
    let described: Vec<(usize, bool, bool, bool, usize)> = MemoryFormat::ALL
        .iter()
        .map(|memory| {
            (
                memory.channels(),
                memory.sixteen_bits(),
                memory.has_alpha(),
                memory.grey(),
                memory.pixel_bytes(),
            )
        })
        .collect();
    assert_eq!(
        described,
        [
            (1, false, false, true, 1),
            (2, false, true, true, 2),
            (3, false, false, false, 3),
            (4, false, true, false, 4),
            (1, true, false, true, 2),
            (2, true, true, true, 4),
            (3, true, false, false, 6),
            (4, true, true, false, 8),
        ]
    );
}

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

#[test]
fn a_fit_of_a_picture_inside_its_box_is_the_picture_and_one_outside_is_shrunk() {
    assert_eq!(protocol::fitted(800, 600, 1000, 1000), (800, 600));
    assert_eq!(protocol::fitted(6000, 4000, 2560, 1600), (2400, 1600));
    assert_eq!(protocol::fitted(4000, 6000, 2560, 1600), (1067, 1600));
    assert_eq!(protocol::fitted(65_535, 1, 100, 100), (100, 1));
    assert_eq!(Request::whole(Colour::Native).size(), Size::Whole);
    assert_eq!(
        Request::whole(Colour::Into(Space::Rec2020)).colour(),
        Colour::Into(Space::Rec2020)
    );
}
