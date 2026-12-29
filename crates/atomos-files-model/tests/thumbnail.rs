// SPDX-License-Identifier: GPL-3.0-or-later

//! The thumbnailer's protocol and Files's policy, without a helper: which
//! files get a thumbnail and at what size, requests and answers written and
//! read -- every malformation said, every answer read back as it was
//! written, no input a panic -- and what the client refuses before it
//! starts anything. The helper itself, and the client with it, are tested
//! by `atomos-files-thumbnailer`'s tests.

use std::path::Path;
use std::time::Duration;

use atomos_confinement::launch;
use atomos_files_model::thumbnail::{
    self, Answer, CONTENT_TYPES, Error, HEADER_LENGTH, LIMIT, MADE_HEADER_LENGTH, MAGIC,
    MAXIMUM_ANSWER_LENGTH, MAXIMUM_IMAGE_BYTES, MAXIMUM_SIZE, MINIMUM_ICON_SIZE, Malformed,
    REQUEST_LENGTH, Refusal, Request, Stop, Thumbnail, answer_length, decodes, make, read,
    shown_at, size_for_scale, thumbnailed,
};
use atomos_syscall::process::ChildStatus;
use atomos_syscall_process::process::Signal;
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
fn png_and_jpeg_files_up_to_the_limit_are_thumbnailed_and_no_others() {
    assert_eq!(CONTENT_TYPES, ["image/png", "image/jpeg"]);
    assert!(decodes("image/png"));
    assert!(decodes("image/jpeg"));
    assert!(!decodes("image/gif"));
    assert!(!decodes("image/svg+xml"));
    assert!(!decodes("IMAGE/PNG"));
    assert_eq!(LIMIT, 50_000_000);
    assert!(thumbnailed("image/png", 0, LIMIT));
    assert!(thumbnailed("image/jpeg", LIMIT, LIMIT));
    assert!(!thumbnailed("image/jpeg", LIMIT + 1, LIMIT));
    assert!(!thumbnailed("text/plain", 10, LIMIT));
    // A limit beyond what the thumbnailer reads is the thumbnailer's.
    assert!(thumbnailed("image/png", MAXIMUM_IMAGE_BYTES, u64::MAX));
    assert!(!thumbnailed("image/png", MAXIMUM_IMAGE_BYTES + 1, u64::MAX));
    assert!(!thumbnailed("image/png", 1, 0));
}

#[test]
fn thumbnails_are_made_at_the_size_of_the_largest_scale_and_shown_from_32_pixels() {
    assert_eq!(
        [0, 1, 2, 3, 4, u32::MAX].map(size_for_scale),
        [256, 256, 512, 1024, 1024, 1024]
    );
    assert_eq!(MINIMUM_ICON_SIZE, 32);
    assert!(!shown_at(16));
    assert!(!shown_at(31));
    assert!(shown_at(32));
    assert!(shown_at(256));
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

#[test]
fn every_error_of_the_client_says_itself() {
    let path = Path::new("/a/b.png").to_path_buf();
    for (error, said) in [
        (
            Error::Size { size: 0 },
            "a thumbnail of 0 pixels was asked for; its longest side is 1 to 1024",
        ),
        (
            Error::File(launch::Input::TooLarge { path, bytes: 9 }),
            "the image could not be handed to the thumbnailer",
        ),
        (
            Error::Channel(std::io::ErrorKind::BrokenPipe.into()),
            "the thumbnailer's channel failed",
        ),
        (
            Error::Start(atomos_confinement::launch::Error::Gone),
            "the thumbnailer could not be started",
        ),
        (
            Error::Deadline {
                within: Duration::ZERO,
            },
            "the thumbnailer had not answered within 0ns, and was ended",
        ),
        (
            Error::Ended {
                status: ChildStatus::Exited(3),
            },
            "the thumbnailer ended before it answered: it exited with 3",
        ),
        (
            Error::Ended {
                status: ChildStatus::Killed(Signal::SYS),
            },
            "the thumbnailer ended before it answered: its filter ended it at a system call off its list (SIGSYS)",
        ),
        (
            Error::Ended {
                status: ChildStatus::Dumped(Signal::from_raw(6)),
            },
            "the thumbnailer ended before it answered: signal 6 ended it, with a dump",
        ),
        (
            Error::Ending(atomos_confinement::launch::Error::Gone),
            "the thumbnailer could not be waited for or ended",
        ),
        (
            Error::Answer(Malformed::Magic),
            "the thumbnailer's answer does not read",
        ),
        (
            Error::Refused {
                refusal: Refusal::Corrupt,
            },
            "the thumbnailer made no thumbnail: the decoder refused the image",
        ),
        (
            Error::Stopped,
            "the thumbnail's asker had gone: no thumbnailer was started",
        ),
        (
            Error::Noted(std::io::ErrorKind::Other.into()),
            "the thumbnailer could not be noted to be ended with its asker",
        ),
    ] {
        assert_eq!(error.to_string(), said);
    }
}

/// A test's directory.
fn directory() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory")
}

/// An asker that has gone has no thumbnailer started for it: the helper,
/// which is not there, is never looked for.
#[test]
fn an_asker_that_has_gone_has_no_thumbnailer_started() {
    let directory = directory();
    let image = directory.path().join("image.png");
    std::fs::write(&image, b"\x89PNG").expect("written");
    let stop = Stop::default();
    stop.clone().stop();
    let made = make(
        Path::new("/nonexistent/atomos-files-thumbnailer"),
        &image,
        256,
        Duration::ZERO,
        &stop,
    );
    assert!(matches!(made, Err(Error::Stopped)), "{made:?}");
}

#[test]
fn what_cannot_be_thumbnailed_is_refused_before_a_helper_is_started() {
    let directory = directory();
    let image = directory.path().join("image.png");
    std::fs::write(&image, b"\x89PNG").expect("written");
    // No helper is there: each is refused before one would be started.
    let helper = Path::new("/nonexistent/atomos-files-thumbnailer");
    let within = Duration::ZERO;
    for size in [0, MAXIMUM_SIZE + 1] {
        let refused = make(helper, &image, size, within, &Stop::default());
        assert!(
            matches!(refused, Err(Error::Size { size: refused }) if refused == size),
            "{refused:?}"
        );
    }
    let missing = make(
        helper,
        &directory.path().join("missing"),
        256,
        within,
        &Stop::default(),
    );
    assert!(
        matches!(&missing, Err(Error::File(launch::Input::Open { source, .. })) if source.kind() == std::io::ErrorKind::NotFound),
        "{missing:?}"
    );
    for special in [Path::new("/dev/null"), directory.path()] {
        let refused = make(helper, special, 256, within, &Stop::default());
        assert!(
            matches!(&refused, Err(Error::File(launch::Input::Special { path })) if path == special),
            "{refused:?}"
        );
    }
    let large = directory.path().join("large.png");
    std::fs::File::create(&large)
        .and_then(|file| file.set_len(MAXIMUM_IMAGE_BYTES + 1))
        .expect("a sparse file");
    let refused = make(helper, &large, 256, within, &Stop::default());
    assert!(
        matches!(refused, Err(Error::File(launch::Input::TooLarge { bytes, .. })) if bytes == MAXIMUM_IMAGE_BYTES + 1),
        "{refused:?}"
    );
    // A file of the limit is read; the helper that is not there is said.
    std::fs::File::create(&large)
        .and_then(|file| file.set_len(MAXIMUM_IMAGE_BYTES))
        .expect("a sparse file");
    let missing = make(helper, &large, 256, within, &Stop::default());
    assert!(
        matches!(
            missing,
            Err(Error::Start(
                atomos_confinement::launch::Error::Start { .. }
            ))
        ),
        "{missing:?}"
    );
    let relative = make(
        Path::new("atomos-files-thumbnailer"),
        &image,
        256,
        within,
        &Stop::default(),
    );
    assert!(
        matches!(
            relative,
            Err(Error::Start(
                atomos_confinement::launch::Error::Relative { .. }
            ))
        ),
        "{relative:?}"
    );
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
    assert_eq!(thumbnail::MAXIMUM_PIXELS, 16384 * 8192);
    assert_eq!(MAXIMUM_IMAGE_BYTES, 64 << 20);
}
