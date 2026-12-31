// SPDX-License-Identifier: GPL-3.0-or-later

//! The thumbnailer's protocol: requests and answers written and read --
//! every malformation said, every answer read back as it was written, no
//! input a panic -- within the protocol's bounds. Files's policy and its
//! client are tested by `atomos-files-model`'s tests, the helper by
//! `atomos-files-thumbnailer`'s.

use atomos_files_thumbnailer_interface::{
    Answer, HEADER_LENGTH, MADE_HEADER_LENGTH, MAGIC, MAXIMUM_ANSWER_LENGTH, MAXIMUM_IMAGE_BYTES,
    MAXIMUM_PIXELS, MAXIMUM_SIZE, Malformed, REQUEST_LENGTH, Refusal, Request, Thumbnail,
    answer_length, read,
};
use proptest::prelude::{any, prop, prop_assert, prop_assert_eq, proptest};
use proptest::strategy::Strategy as _;

/// A thumbnail's header: the magic, a thumbnail's status, and the three
/// words.
fn header(width: u32, height: u32, stride: u32) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    bytes.push(0);
    for word in [width, height, stride] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    bytes
}

/// A thumbnail of `width` by `height`, its rows `stride` long, of bytes
/// counting up.
fn thumbnail_of(width: u32, height: u32, stride: u32) -> Thumbnail {
    let length = usize::try_from(stride * height).expect("a length");
    Thumbnail {
        width,
        height,
        stride,
        pixels: (0..length)
            .map(|at| u8::try_from(at % 251).expect("a byte"))
            .collect(),
    }
}

#[test]
fn a_request_is_written_and_read_back_and_one_out_of_bounds_is_refused() {
    for size in [1, 256, MAXIMUM_SIZE] {
        let request = Request::new(size).expect("a size");
        assert_eq!(request.size(), size);
        let bytes = request.bytes();
        assert_eq!(bytes.len(), REQUEST_LENGTH);
        assert_eq!(&bytes[..4], b"ATMT");
        assert_eq!(Request::read(&bytes), Ok(request));
    }
    assert_eq!(Request::new(0), Err(Malformed::Size { size: 0 }));
    assert_eq!(
        Request::new(MAXIMUM_SIZE + 1),
        Err(Malformed::Size { size: 1025 })
    );
    assert_eq!(
        Request::read(b"ATMT\x00\x00\x00\x00"),
        Err(Malformed::Size { size: 0 })
    );
    assert_eq!(
        Request::read(b"ATMT\xff\xff\xff\xff"),
        Err(Malformed::Size { size: u32::MAX })
    );
    assert_eq!(
        Request::read(b"ATMX\x01\x00\x00\x00"),
        Err(Malformed::Magic)
    );
    for input in [&b"ATMT\x01\x00\x00"[..], b"ATMT\x01\x00\x00\x00\x00", b""] {
        assert_eq!(
            Request::read(input),
            Err(Malformed::Length {
                expected: 8,
                length: input.len()
            })
        );
    }
}

#[test]
fn every_refusal_is_written_as_its_code_and_read_back() {
    for (code, refusal) in (1..).zip(Refusal::ALL) {
        assert_eq!(refusal.code(), code);
        assert_eq!(Refusal::of_code(code), Some(refusal));
        let bytes = Answer::Refused(refusal).bytes();
        assert_eq!(bytes, [b'A', b'T', b'M', b'T', code]);
        assert_eq!(answer_length(&bytes), Ok(Some(HEADER_LENGTH)));
        assert_eq!(read(&bytes), Ok(Answer::Refused(refusal)));
    }
    assert_eq!(Refusal::of_code(0), None);
    assert_eq!(Refusal::of_code(7), None);
    let said: Vec<String> = Refusal::ALL.iter().map(ToString::to_string).collect();
    assert_eq!(
        said,
        [
            "the request was not one",
            "the image could not be read",
            "the image is longer than the thumbnailer reads",
            "the image is no PNG and no JPEG",
            "the image declares more pixels than the thumbnailer decodes",
            "the decoder refused the image",
        ]
    );
}

#[test]
fn a_thumbnail_is_written_and_read_back_at_the_least_and_the_most() {
    for thumbnail in [
        thumbnail_of(1, 1, 4),
        thumbnail_of(2, 3, 9),
        thumbnail_of(1024, 1024, 4096),
        thumbnail_of(1, 1024, 4096),
    ] {
        let bytes = Answer::Made(thumbnail.clone()).bytes();
        assert_eq!(answer_length(&bytes), Ok(Some(bytes.len())));
        assert_eq!(read(&bytes), Ok(Answer::Made(thumbnail)));
    }
    assert_eq!(
        Answer::Made(thumbnail_of(1024, 1024, 4096)).bytes().len(),
        MAXIMUM_ANSWER_LENGTH
    );
    assert_eq!(MADE_HEADER_LENGTH, header(1, 1, 4).len());
}

#[test]
fn an_answer_s_length_is_known_from_its_header_and_not_before() {
    let whole = Answer::Made(thumbnail_of(3, 2, 12)).bytes();
    for end in 0..MADE_HEADER_LENGTH {
        assert_eq!(answer_length(&whole[..end]), Ok(None), "{end} bytes");
    }
    assert_eq!(
        answer_length(&whole[..MADE_HEADER_LENGTH]),
        Ok(Some(MADE_HEADER_LENGTH + 24))
    );
    // A prefix that is no magic's is refused at its first byte.
    assert_eq!(answer_length(b"X"), Err(Malformed::Magic));
    assert_eq!(answer_length(b"ATX"), Err(Malformed::Magic));
    assert_eq!(answer_length(b"ATMT"), Ok(None));
}

#[test]
fn every_malformed_answer_is_refused_with_why() {
    let cases: Vec<(Vec<u8>, Malformed)> = vec![
        (b"ATMX\x00".to_vec(), Malformed::Magic),
        (b"ATMT\x07".to_vec(), Malformed::Status { status: 7 }),
        (b"ATMT\xff".to_vec(), Malformed::Status { status: 255 }),
        (
            header(0, 1, 4),
            Malformed::Dimensions {
                width: 0,
                height: 1,
            },
        ),
        (
            header(1, 1025, 4),
            Malformed::Dimensions {
                width: 1,
                height: 1025,
            },
        ),
        (
            header(u32::MAX, u32::MAX, u32::MAX),
            Malformed::Dimensions {
                width: u32::MAX,
                height: u32::MAX,
            },
        ),
        (
            header(2, 1, 7),
            Malformed::Stride {
                stride: 7,
                width: 2,
            },
        ),
        (
            header(2, 1, 4097),
            Malformed::Stride {
                stride: 4097,
                width: 2,
            },
        ),
        (
            header(1, 1, 4),
            Malformed::Length {
                expected: 21,
                length: 17,
            },
        ),
        (
            b"ATMT".to_vec(),
            Malformed::Length {
                expected: 5,
                length: 4,
            },
        ),
        (
            b"ATMT\x00\x01".to_vec(),
            Malformed::Length {
                expected: 17,
                length: 6,
            },
        ),
        (
            b"ATMT\x01!".to_vec(),
            Malformed::Length {
                expected: 5,
                length: 6,
            },
        ),
    ];
    for (input, malformed) in cases {
        assert_eq!(read(&input), Err(malformed), "{input:?}");
    }
    let mut long = Answer::Made(thumbnail_of(1, 1, 4)).bytes();
    long.push(0);
    assert_eq!(
        read(&long),
        Err(Malformed::Length {
            expected: 21,
            length: 22
        })
    );
}

#[test]
fn every_malformation_says_itself() {
    for (malformed, said) in [
        (
            Malformed::Magic,
            "it does not begin with the thumbnailer's magic",
        ),
        (
            Malformed::Status { status: 9 },
            "its status 9 is no thumbnail and no refusal",
        ),
        (
            Malformed::Size { size: 0 },
            "the size 0 is outside 1 to 1024 pixels",
        ),
        (
            Malformed::Dimensions {
                width: 0,
                height: 2,
            },
            "a thumbnail of 0 by 2 pixels is outside 1 to 1024 a side",
        ),
        (
            Malformed::Larger {
                width: 3,
                height: 2,
                size: 2,
            },
            "a thumbnail of 3 by 2 pixels is larger than the 2 asked for",
        ),
        (
            Malformed::Stride {
                stride: 3,
                width: 1,
            },
            "a stride of 3 bytes does not fit a row of 1 pixels",
        ),
        (
            Malformed::Length {
                expected: 5,
                length: 6,
            },
            "it is 6 bytes long, and its header says 5",
        ),
    ] {
        assert_eq!(malformed.to_string(), said);
    }
}

/// A thumbnail of any size the protocol holds.
fn any_thumbnail() -> impl proptest::strategy::Strategy<Value = Thumbnail> {
    (1..=64_u32, 1..=64_u32, 0..=16_u32).prop_flat_map(|(width, height, padding)| {
        let stride = width * 4 + padding;
        let length = usize::try_from(stride * height).expect("a length");
        prop::collection::vec(any::<u8>(), length).prop_map(move |pixels| Thumbnail {
            width,
            height,
            stride,
            pixels,
        })
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn every_answer_written_is_read_back_as_it_was(thumbnail in any_thumbnail()) {
        let answer = Answer::Made(thumbnail);
        let bytes = answer.bytes();
        prop_assert_eq!(answer_length(&bytes), Ok(Some(bytes.len())));
        prop_assert_eq!(read(&bytes), Ok(answer));
    }

    #[test]
    fn any_bytes_are_an_answer_written_as_they_are_or_said_malformed(
        input in prop::collection::vec(any::<u8>(), 0..64),
        prefixed in any::<bool>(),
    ) {
        // Half of them begin as an answer, so that the reading goes past
        // the magic.
        let input = if prefixed { [&MAGIC[..], &input].concat() } else { input };
        match read(&input) {
            Ok(answer) => prop_assert_eq!(&answer.bytes(), &input),
            Err(malformed) => prop_assert!(!malformed.to_string().is_empty()),
        }
        // A length said is never past the longest answer.
        if let Ok(Some(length)) = answer_length(&input) {
            prop_assert!(length <= MAXIMUM_ANSWER_LENGTH);
        }
    }

    #[test]
    fn every_prefix_of_an_answer_says_nothing_or_the_whole_length(
        thumbnail in any_thumbnail(),
        cut in any::<prop::sample::Index>(),
    ) {
        let bytes = Answer::Made(thumbnail).bytes();
        let end = cut.index(bytes.len() + 1);
        let length = answer_length(&bytes[..end]);
        prop_assert!(
            length == Ok(None) && end < MADE_HEADER_LENGTH
                || length == Ok(Some(bytes.len())) && end >= MADE_HEADER_LENGTH,
            "{:?} at {}", length, end
        );
        if end < bytes.len() {
            let is_short = matches!(read(&bytes[..end]), Err(Malformed::Length { .. }));
            prop_assert!(is_short);
        }
    }

    #[test]
    fn every_request_in_bounds_is_read_back_and_any_other_refused(size in any::<u32>()) {
        match Request::new(size) {
            Ok(request) => prop_assert_eq!(Request::read(&request.bytes()), Ok(request)),
            Err(malformed) => {
                prop_assert_eq!(malformed, Malformed::Size { size });
                prop_assert!(size == 0 || size > MAXIMUM_SIZE);
            }
        }
    }
}

#[test]
fn the_protocol_s_bounds_are_the_freedesktop_sizes_and_four_mebibytes_of_pixels() {
    assert_eq!(MAXIMUM_SIZE, 1024);
    assert_eq!(MAXIMUM_ANSWER_LENGTH, 17 + 4 * 1024 * 1024);
    assert_eq!(MAXIMUM_PIXELS, 16384 * 8192);
    assert_eq!(MAXIMUM_IMAGE_BYTES, 64 << 20);
}
