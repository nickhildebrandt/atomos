// SPDX-License-Identifier: GPL-3.0-or-later

//! An MP3's Info frame: the frames' headers read, the empty frame laid out
//! at every rate and layout, a stream read once, and the frame filled --
//! each against the formats' own specifications (ISO/IEC 11172-3, Xing's
//! fields, LAME's tag) and every way a stream can be refused.

use std::io::{Cursor, Read, Seek, SeekFrom, Write};

use atomos_sound_recorder_model::mp3::{self, ENCODER_DELAY, Frame, Unfinished};

/// The header of a Layer III frame without a checksum: MPEG-1 (`0x03`),
/// MPEG-2 (`0x02`) or MPEG-2.5 (`0x00`), the bit rate's and the rate's
/// indices, the padding bit and the mode.
fn header(version: u8, bit_rate: u8, rate: u8, padding: bool, mode: u8) -> [u8; 4] {
    [
        0xff,
        0xe0 | (version << 3) | 0x02 | 0x01,
        (bit_rate << 4) | (rate << 2) | (u8::from(padding) << 1),
        mode << 6,
    ]
}

/// A frame of sound of `header`, its body zero but for `fill`.
fn sound(header: [u8; 4], fill: u8) -> Vec<u8> {
    let length = mp3::frame(header)
        .unwrap_or_else(|| panic!("{header:02x?} is no frame"))
        .length;
    let mut frame = vec![fill; length];
    frame[..4].copy_from_slice(&header);
    frame
}

/// A stream of 48 kHz in `mode`: its empty Info frame, then `frames`
/// frames of 128 kbit/s, every third padded.
fn stream(mode: u8, frames: usize) -> Vec<u8> {
    let channels = if mode == 0x03 { 1 } else { 2 };
    let mut bytes = mp3::empty(48_000, channels).unwrap_or_else(|| panic!("no Info frame"));
    for index in 0..frames {
        let fill = u8::try_from(index % 251).unwrap_or(0);
        bytes.extend(sound(header(0x03, 9, 1, index % 3 == 0, mode), fill));
    }
    bytes
}

/// The frame `bytes` begins with.
fn first(bytes: &[u8]) -> Frame {
    mp3::frame([bytes[0], bytes[1], bytes[2], bytes[3]])
        .unwrap_or_else(|| panic!("{:02x?} begins no frame", &bytes[..4]))
}

/// LAME's CRC-16 as the specification of the tag says it: the
/// polynomial 0x8005, reflected, from zero -- written apart from the
/// model's, a table of bytes made bit by bit.
fn checksum(bytes: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for byte in bytes {
        crc ^= u16::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xa001
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// Verifies: R22.18. Technique: partition. Oracle: specification.
///
/// ISO/IEC 11172-3's header: each valid class -- the three versions, a
/// stereo and a mono layout, a padded frame -- read as its length, its
/// samples and its side information, and each invalid one refused: the
/// synchronisation, the reserved version, another layer, the free format,
/// the reserved bit rate and rate.
#[test]
fn a_frame_s_header_says_its_length_samples_and_side_information() {
    let read = |bytes| mp3::frame(bytes);
    assert_eq!(
        read(header(0x03, 9, 1, false, 0x01)),
        Some(Frame {
            version: 1,
            length: 384,
            samples: 1152,
            side_information: 32,
            rate: 48_000,
            mono: false,
        })
    );
    assert_eq!(
        read(header(0x03, 9, 0, true, 0x03)),
        Some(Frame {
            version: 1,
            length: 418,
            samples: 1152,
            side_information: 17,
            rate: 44_100,
            mono: true,
        })
    );
    assert_eq!(
        read(header(0x02, 8, 1, false, 0x00)),
        Some(Frame {
            version: 2,
            length: 192,
            samples: 576,
            side_information: 17,
            rate: 24_000,
            mono: false,
        })
    );
    assert_eq!(
        read(header(0x00, 1, 2, false, 0x03)),
        Some(Frame {
            version: 25,
            length: 72,
            samples: 576,
            side_information: 9,
            rate: 8_000,
            mono: true,
        })
    );
    let good = header(0x03, 9, 1, false, 0x01);
    let mut unsynchronised = good;
    unsynchronised[0] = 0xfe;
    let mut half = good;
    half[1] &= 0x1f;
    let mut layer_two = good;
    layer_two[1] ^= 0x06;
    for refused in [
        unsynchronised,
        half,
        layer_two,
        header(0x01, 9, 1, false, 0x01),
        header(0x03, 0, 1, false, 0x01),
        header(0x03, 15, 1, false, 0x01),
        header(0x03, 9, 3, false, 0x01),
    ] {
        assert_eq!(read(refused), None, "{refused:02x?}");
    }
}

/// Verifies: R22.18. Technique: boundary. Oracle: specification.
///
/// The empty Info frame is the smallest of its rate that holds Xing's
/// fields and LAME's tag: behind a header of four bytes and the side
/// information, 4 + 4 + 4 + 4 + 100 bytes and 36 more -- at 48 kHz 192
/// bytes (64 kbit/s) for both layouts, where 56 kbit/s's 168 fall short;
/// its only word Xing's tag, its flags none. Every rate of every version
/// has one; another rate, and a third channel, have none.
#[test]
fn the_empty_info_frame_is_the_smallest_that_holds_xing_s_fields_and_lame_s_tag() {
    for (rate, channels, length) in [
        (48_000, 2, 192),
        (48_000, 1, 192),
        (44_100, 2, 208),
        (44_100, 1, 182),
        (32_000, 2, 216),
        (32_000, 1, 180),
    ] {
        let info = mp3::empty(rate, channels).unwrap_or_else(|| panic!("{rate} {channels}"));
        assert_eq!(info.len(), length, "{rate} {channels}");
        let read = first(&info);
        assert_eq!((read.rate, read.mono), (rate, channels == 1));
        let side = read.side_information;
        assert!(length >= 4 + side + 116 + 36, "{rate} {channels}");
        // The next smaller bit rate falls short.
        let mut smaller = [info[0], info[1], info[2] - 0x10, info[3]];
        smaller[2] &= 0xfd;
        let short = mp3::frame(smaller).unwrap_or_else(|| panic!("{smaller:02x?}"));
        assert!(short.length < 4 + side + 116 + 36, "{rate} {channels}");
        assert_eq!(&info[4 + side..4 + side + 4], b"Xing");
        assert!(info[4..4 + side].iter().all(|byte| *byte == 0));
        assert!(info[4 + side + 4..].iter().all(|byte| *byte == 0));
        assert_eq!(info[1] & 0x01, 0x01, "no checksum");
    }
    for rate in [22_050, 24_000, 16_000, 11_025, 12_000, 8_000] {
        for channels in [1, 2] {
            let info = mp3::empty(rate, channels).unwrap_or_else(|| panic!("{rate}"));
            let read = first(&info);
            assert_eq!(read.rate, rate);
            assert!(info.len() >= 4 + read.side_information + 116 + 36);
        }
    }
    assert_eq!(mp3::empty(96_000, 2), None);
    assert_eq!(mp3::empty(48_000, 3), None);
    assert_eq!(mp3::empty(48_000, 0), None);
}

/// Verifies: R22.18. Technique: scenario. Oracle: specification.
///
/// A finished stream read once and its Info frame filled, as Xing's
/// fields and LAME's tag are read: the frames of sound counted without
/// the Info frame, the stream's bytes, the seek points (the share of the
/// sound's bytes ahead of each hundredth of the frames), the version, the
/// delay of 576 and the padding the frames hold behind the samples, the
/// stream's length, the frames' checksum and the tag's -- written in place
/// by `finish`, the frame's length the same, every other byte unchanged.
#[test]
fn a_finished_stream_s_info_frame_says_its_frames_bytes_delay_and_padding() {
    for mode in [0x01, 0x03] {
        let original = stream(mode, 40);
        let info_length = first(&original).length;
        let frames = 40_u64;
        // LAME's flush (lame.c 2127 to 2143): 576 ahead, the samples, and
        // padding to a whole frame, one more where fewer than 576 are left.
        let samples = frames * 1152 - ENCODER_DELAY - 1000;
        let mut file = Cursor::new(original.clone());
        mp3::finish(&mut file, samples)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let finished = file.into_inner();
        assert_eq!(finished.len(), original.len());
        assert_eq!(finished[info_length..], original[info_length..]);
        let side = if mode == 0x03 { 17 } else { 32 };
        let xing = 4 + side;
        assert_eq!(finished[..3], original[..3]);
        assert_eq!(finished[3], header(0x03, 9, 1, true, mode)[3]);
        assert_eq!(&finished[xing..xing + 4], b"Xing");
        let word = |at: usize| {
            u64::from(u32::from_be_bytes([
                finished[at],
                finished[at + 1],
                finished[at + 2],
                finished[at + 3],
            ]))
        };
        let length = u64::try_from(finished.len()).unwrap_or(0);
        assert_eq!(word(xing + 4), 0x07, "frames, bytes, seek points");
        assert_eq!(word(xing + 8), frames);
        assert_eq!(word(xing + 12), length);
        let sound = finished.len() - info_length;
        let starts: Vec<usize> = (0..40)
            .scan(0, |ahead, index| {
                let start = *ahead;
                *ahead += if index % 3 == 0 { 385 } else { 384 };
                Some(start)
            })
            .collect();
        for point in 0..100 {
            assert_eq!(
                usize::from(finished[xing + 16 + point]),
                starts[point * 40 / 100] * 256 / sound,
                "seek point {point}"
            );
        }
        let tag = xing + 16 + 100;
        assert_eq!(&finished[tag..tag + 9], b"LAME3.100");
        assert!(finished[tag + 9..tag + 21].iter().all(|byte| *byte == 0));
        let delay = (u64::from(finished[tag + 21]) << 4) | (u64::from(finished[tag + 22]) >> 4);
        let padding = (u64::from(finished[tag + 22] & 0x0f) << 8) | u64::from(finished[tag + 23]);
        assert_eq!((delay, padding), (576, 1000));
        assert_eq!(frames * 1152 - delay - padding, samples);
        assert!(finished[tag + 24..tag + 28].iter().all(|byte| *byte == 0));
        assert_eq!(word(tag + 28), length);
        let music = u16::from_be_bytes([finished[tag + 32], finished[tag + 33]]);
        assert_eq!(music, checksum(&finished[info_length..]));
        let own = u16::from_be_bytes([finished[tag + 34], finished[tag + 35]]);
        assert_eq!(own, checksum(&finished[..tag + 34]));
        assert!(
            finished[tag + 36..info_length]
                .iter()
                .all(|byte| *byte == 0)
        );
        // Read again, the filled stream is the same stream.
        let again = mp3::read(&mut finished.as_slice())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(again.frames, 40);
        assert_eq!(again.info, finished[..info_length]);
    }
}

/// Verifies: R22.18. Technique: boundary. Oracle: specification.
///
/// The samples' bounds: the frames hold them behind the delay with no
/// padding at all, and with the most LAME's twelve bits say, 4095; one
/// more sample than the frames hold, or one fewer than the padding's
/// bound, is refused. A stream of no sound holds none.
#[test]
fn the_samples_must_fit_the_frames_behind_the_delay_and_the_tag_s_padding() {
    let read = mp3::read(&mut stream(0x01, 10).as_slice())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let held = 10 * 1152 - ENCODER_DELAY;
    for samples in [held, held - 4095] {
        assert!(mp3::filled(&read, samples).is_ok(), "{samples}");
    }
    for samples in [held + 1, held - 4096] {
        assert!(
            matches!(
                mp3::filled(&read, samples),
                Err(Unfinished::Samples { frames: 10, samples: refused }) if refused == samples
            ),
            "{samples}"
        );
    }
    let empty = mp3::read(&mut stream(0x01, 0).as_slice())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        (empty.frames, empty.first, empty.seek_points),
        (0, None, [0; 100])
    );
    assert!(matches!(
        mp3::filled(&empty, 0),
        Err(Unfinished::Samples { frames: 0, .. })
    ));
}

/// A reader that says "interrupted" before every read, as a signal does,
/// then reads on.
struct Interrupted<R> {
    inner: R,
    interrupted: bool,
}

impl<R: Read> Read for Interrupted<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.interrupted = !self.interrupted;
        if self.interrupted {
            Err(std::io::ErrorKind::Interrupted.into())
        } else {
            self.inner.read(buffer)
        }
    }
}

/// A file whose reads or writes fail, as a disk that went does.
struct Failing {
    inner: Cursor<Vec<u8>>,
    reads: bool,
}

impl Read for Failing {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.reads {
            self.inner.read(buffer)
        } else {
            Err(std::io::Error::other("the disk went"))
        }
    }
}

impl Write for Failing {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("the disk is full"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Seek for Failing {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(to)
    }
}

/// Verifies: R22.18. Technique: fault-injection. Oracle: specification.
///
/// Every way a stream is refused, each where it occurs: nothing at all,
/// a first frame no header begins or without Xing's or Info's tag, an
/// Info frame or a frame cut off, a header cut off, bytes no frame begins
/// at, a frame of another rate, an Info frame too small for LAME's tag; a
/// read that fails, a write that fails -- and a read interrupted by a
/// signal goes on.
#[test]
fn every_stream_that_cannot_be_finished_is_refused_with_where_and_why() {
    let read = |bytes: &[u8]| mp3::read(&mut &bytes[..]);
    assert!(matches!(read(&[]), Err(Unfinished::NoInfo)));
    assert!(matches!(read(&[0; 8]), Err(Unfinished::NoInfo)));
    let good = stream(0x01, 3);
    assert!(matches!(read(&good[..100]), Err(Unfinished::Cut { at: 0 })));
    assert!(matches!(read(&good[..4]), Err(Unfinished::Cut { at: 0 })));
    let mut untagged = good.clone();
    untagged[36..40].copy_from_slice(b"Xinf");
    assert!(matches!(read(&untagged), Err(Unfinished::NoInfo)));
    let mut info = good.clone();
    info[36..40].copy_from_slice(b"Info");
    assert!(read(&info).is_ok());
    assert!(matches!(
        read(&good[..194]),
        Err(Unfinished::Cut { at: 192 })
    ));
    assert!(matches!(
        read(&good[..300]),
        Err(Unfinished::Cut { at: 192 })
    ));
    // A frame's header whole, and nothing of its body behind it.
    assert!(matches!(
        read(&good[..196]),
        Err(Unfinished::Cut { at: 192 })
    ));
    let mut junk = good.clone();
    junk.extend([0x00; 8]);
    assert!(matches!(
        read(&junk),
        Err(Unfinished::Unsynchronised { at: 1345 })
    ));
    let mut mixed = good.clone();
    mixed.extend(sound(header(0x03, 9, 0, false, 0x01), 0));
    assert!(matches!(read(&mixed), Err(Unfinished::Mixed { at: 1345 })));
    let mut layout = good.clone();
    layout.extend(sound(header(0x03, 9, 1, false, 0x03), 0));
    assert!(matches!(read(&layout), Err(Unfinished::Mixed { at: 1345 })));
    // An Info frame of 32 kbit/s: 96 bytes, no room for Xing's fields.
    let mut small = sound(header(0x03, 1, 1, false, 0x01), 0);
    small[36..40].copy_from_slice(b"Xing");
    small.extend(sound(header(0x03, 9, 1, false, 0x01), 0));
    let stream_of_small =
        read(&small).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(matches!(
        mp3::filled(&stream_of_small, 0),
        Err(Unfinished::Small { length: 96 })
    ));
    let mut unheaded = stream_of_small;
    unheaded.info[0] = 0;
    assert!(matches!(mp3::filled(&unheaded, 0), Err(Unfinished::NoInfo)));
    let mut interrupted = Interrupted {
        inner: good.as_slice(),
        interrupted: false,
    };
    assert_eq!(
        mp3::read(&mut interrupted)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .frames,
        3
    );
    let samples = 3 * 1152 - ENCODER_DELAY - 600;
    let mut unreadable = Failing {
        inner: Cursor::new(good.clone()),
        reads: false,
    };
    let refused = mp3::finish(&mut unreadable, samples);
    assert!(matches!(refused, Err(Unfinished::Read(_))), "{refused:?}");
    let mut full = Failing {
        inner: Cursor::new(good),
        reads: true,
    };
    let refused = mp3::finish(&mut full, samples);
    assert!(
        matches!(refused, Err(Unfinished::Written(_))),
        "{refused:?}"
    );
    assert_eq!(
        refused.map_err(|error| atomos_error::said(&error)),
        Err("the recording's first frame could not be written: the disk is full".to_owned())
    );
}

/// Verifies: R22.18. Technique: partition. Oracle: specification.
///
/// LAME's checksum is CRC-16/ARC: "123456789" checks to 0xBB3D, the
/// catalogue's check value; nothing checks to its start; and a checksum
/// carried on over two parts is that of the whole.
#[test]
fn lame_s_checksum_is_crc_16_arc() {
    assert_eq!(mp3::crc16(b"123456789", 0), 0xbb3d);
    assert_eq!(mp3::crc16(b"", 0x1234), 0x1234);
    assert_eq!(
        mp3::crc16(b"6789", mp3::crc16(b"12345", 0)),
        mp3::crc16(b"123456789", 0)
    );
    assert_eq!(mp3::crc16(b"atomos", 0), checksum(b"atomos"));
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: R22.18. Technique: property. Oracle: specification.
    ///
    /// Any stream of frames, padded or not, in either layout: finished for
    /// any samples its frames hold behind the delay with a padding LAME's
    /// tag holds, it reads back as the same frames, its Info frame's
    /// delay and padding say exactly those samples, and nothing but that
    /// frame changed.
    #[test]
    fn any_finished_stream_says_exactly_its_samples(
        mono in proptest::prelude::any::<bool>(),
        frames in 5_usize..60,
        short in 0_u64..4096,
    ) {
        let mode = if mono { 0x03 } else { 0x01 };
        let original = stream(mode, frames);
        let held = u64::try_from(frames).unwrap_or(0) * 1152 - ENCODER_DELAY;
        let samples = held - short;
        let mut file = Cursor::new(original.clone());
        mp3::finish(&mut file, samples).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let finished = file.into_inner();
        let info = mp3::empty(48_000, if mono { 1 } else { 2 }).map_or(0, |info| info.len());
        proptest::prop_assert_eq!(&finished[info..], &original[info..]);
        let read = mp3::read(&mut finished.as_slice()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        proptest::prop_assert_eq!(usize::try_from(read.frames).ok(), Some(frames));
        let tag = 4 + if mono { 17 } else { 32 } + 116;
        let delay = (u64::from(finished[tag + 21]) << 4) | (u64::from(finished[tag + 22]) >> 4);
        let padding = (u64::from(finished[tag + 22] & 0x0f) << 8) | u64::from(finished[tag + 23]);
        proptest::prop_assert_eq!(u64::from(read.frames) * 1152 - delay - padding, samples);
    }
}
