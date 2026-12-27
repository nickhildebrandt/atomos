// SPDX-License-Identifier: GPL-3.0-or-later

//! An MP3 recording's first frame, the Info frame, which says its length:
//! written empty before the first sound, and filled in place once the
//! recording is finished (decision 0143 point 4, as amended 2026-12-26;
//! roadmap M22.223).
//!
//! An MP3 stream is the encoder's frames, each of its own length, read by
//! its four-byte header (ISO/IEC 11172-3 section 2.4.2.3, 13818-3 for the
//! lower rates). The Info frame is a frame of silence ahead of them whose
//! side information holds no sound: Xing's fields -- the count of frames,
//! the count of bytes, a table of a hundred seek points -- and LAME's tag
//! behind them, which says the samples the encoder put ahead of the sound
//! and behind it, so that a reader plays exactly the samples recorded
//! (`gstmpegaudioparse.c` of `GStreamer` 1.26.2, lines 38 to 110 and 1017
//! to 1200; LAME 3.100's `VbrTag.c`, lines 615 to 862 and 900 to 1008).
//!
//! The encoder writes no such frame of its own (`gstlamemp3enc.c` line
//! 890, `lame_set_bWriteVbrTag (lame->lgf, 0)`), and `GStreamer`'s
//! `xingmux` writes one too small for LAME's tag: the smallest bit rate
//! that holds Xing's fields alone (`gstxingmux.c` lines 273 to 285), and
//! a count that numbers the Xing frame among the frames of sound (line
//! 326). So the Sound Recorder writes the frame itself: [`empty`] when the
//! file is made, the stream appended behind it, and [`finish`] at its end,
//! in place, the frame's length unchanged, so nothing else in the file
//! moves. A recording cut off before its end keeps its empty frame, which
//! every reader passes over as a frame of no sound, and plays.

use std::io::{Read, Seek, SeekFrom, Write};

/// The samples LAME puts ahead of the sound: `ENCDELAY`, 576
/// (`libmp3lame/encoder.h` line 57 of LAME 3.100), which `lame_init_params`
/// makes the encoder's delay (`lame.c` line 2361). Behind the sound it pads
/// to a whole frame, and one more where that leaves fewer than 576
/// (`lame.c` lines 2127 to 2143): what the frames hold beyond these and the
/// sound, which [`filled`] works out from the samples the encoder took.
pub const ENCODER_DELAY: u64 = 576;

/// The longest padding LAME's tag holds: twelve bits.
const LONGEST_PADDING: u64 = 0x0fff;

/// The seek points of Xing's table, one for each hundredth of the time.
const SEEK_POINTS: usize = 100;

/// The tag of a frame of Xing's fields in a stream of variable bit rate
/// (`VbrTag.c` lines 70 and 971 to 976); "Info" is its name in a stream of
/// one bit rate.
const XING: &[u8; 4] = b"Xing";

/// The flags of the fields written: the count of frames, of bytes, and the
/// table of seek points (`gstmpegaudioparse.c` lines 1036 to 1043). No VBR
/// scale: the quality is the catalogue's step, which no reader asks.
const FLAGS: u32 = 0x0000_0007;

/// Xing's fields: the tag, the flags, the two counts and the table.
const XING_FIELDS: usize = 4 + 4 + 4 + 4 + SEEK_POINTS;

/// LAME's tag: nine bytes of the encoder's version, its revision and
/// method, the low-pass, the replay gain, the flags, the bit rate, the
/// delay and padding, the misc byte, the gain, the preset, the music's
/// length and its checksum, and the tag's own checksum (`VbrTag.c` lines
/// 804 to 859).
const LAME_TAG: usize = 36;

/// The encoder's short version LAME writes (`VbrTag.c` lines 642 and 804):
/// the library the Sound Recorder encodes by, at the version Debian 13
/// ships.
const VERSION: &[u8; 9] = b"LAME3.100";

/// What a frame's header says: its MPEG version, its length in bytes, the
/// samples each channel holds in it, its side information's length, its
/// rate and whether it is mono.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame {
    /// MPEG-1 (1), MPEG-2 (2) or MPEG-2.5 (25).
    pub version: u8,
    /// Its length in bytes, header included.
    pub length: usize,
    /// The samples of each channel it holds: 1152 in MPEG-1, 576 below.
    pub samples: u64,
    /// The length of its side information, behind the header.
    pub side_information: usize,
    /// Its sampling rate in hertz.
    pub rate: u32,
    /// Whether it holds one channel.
    pub mono: bool,
}

/// The kilobits a second of Layer III, by the header's index: MPEG-1's,
/// then MPEG-2's and MPEG-2.5's (ISO/IEC 11172-3 table 2.4.2.3, 13818-3
/// table 2.4.2.1). Index 0 is the free format, 15 reserved.
const BIT_RATES: [[u32; 15]; 2] = [
    [
        0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
    ],
    [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
];

/// The sampling rates, by the header's index: MPEG-1's, MPEG-2's,
/// MPEG-2.5's. Index 3 is reserved.
const RATES: [[u32; 3]; 3] = [
    [44_100, 48_000, 32_000],
    [22_050, 24_000, 16_000],
    [11_025, 12_000, 8_000],
];

/// The frame whose header is `header`, where it is one of Layer III: the
/// synchronisation's eleven bits, a version and a layer that are no
/// reserved values, a bit rate of the table -- not the free format, whose
/// length no header says -- and a sampling rate of the table.
#[must_use]
pub fn frame(header: [u8; 4]) -> Option<Frame> {
    if header[0] != 0xff || header[1] & 0xe0 != 0xe0 || (header[1] >> 1) & 0x03 != 0x01 {
        return None;
    }
    let (version, table, rates) = match (header[1] >> 3) & 0x03 {
        0x03 => (1, 0, 0),
        0x02 => (2, 1, 1),
        0x00 => (25, 1, 2),
        _ => return None,
    };
    let kilobits = *BIT_RATES[table].get(usize::from(header[2] >> 4))?;
    let rate = *RATES[rates].get(usize::from((header[2] >> 2) & 0x03))?;
    if kilobits == 0 {
        return None;
    }
    let padding = u32::from((header[2] >> 1) & 0x01);
    let mono = header[3] >> 6 == 0x03;
    let (coefficient, samples, side_information) = match (version, mono) {
        (1, false) => (144, 1152, 32),
        (1, true) => (144, 1152, 17),
        (_, false) => (72, 576, 17),
        (_, true) => (72, 576, 9),
    };
    let length = usize::try_from(coefficient * kilobits * 1000 / rate + padding).ok()?;
    Some(Frame {
        version,
        length,
        samples,
        side_information,
        rate,
        mono,
    })
}

/// The empty Info frame of a stream at `rate` hertz of `channels`
/// channels, where one is written at that rate: a header of Layer III
/// without a checksum, at the smallest bit rate whose frame holds Xing's
/// fields and LAME's tag -- at 48 kHz 64 kbit/s, 192 bytes, stereo or mono
/// -- mono for one channel and joint stereo for two, as LAME's frames are;
/// its side information and its fields zero but for Xing's tag, so that a
/// reader takes it for a frame of no sound and finds no count in it.
#[must_use]
pub fn empty(rate: u32, channels: u32) -> Option<Vec<u8>> {
    let (version, rates) = match rate {
        44_100 | 48_000 | 32_000 => (0x03, 0),
        22_050 | 24_000 | 16_000 => (0x02, 1),
        11_025 | 12_000 | 8_000 => (0x00, 2),
        _ => return None,
    };
    let rate_index = RATES[rates].iter().position(|known| *known == rate)?;
    let mode = match channels {
        1 => 0x03,
        2 => 0x01,
        _ => return None,
    };
    (1..15_u8).find_map(|bit_rate| {
        // Sync, version, Layer III, no checksum; the bit rate, the rate, no
        // padding; the mode.
        let header = [
            0xff,
            0xe0 | (version << 3) | (0x01 << 1) | 0x01,
            (bit_rate << 4) | (u8::try_from(rate_index).ok()? << 2),
            mode << 6,
        ];
        let read = frame(header)?;
        (read.length >= tag_start(&read) + LAME_TAG).then(|| {
            let mut bytes = vec![0; read.length];
            bytes[..4].copy_from_slice(&header);
            let xing = 4 + read.side_information;
            bytes[xing..xing + 4].copy_from_slice(XING);
            bytes
        })
    })
}

/// Where Xing's fields of `frame` begin: behind its header and its side
/// information.
const fn xing_start(frame: &Frame) -> usize {
    4 + frame.side_information
}

/// Where LAME's tag of `frame` begins: behind Xing's fields.
const fn tag_start(frame: &Frame) -> usize {
    xing_start(frame) + XING_FIELDS
}

/// What one read of a finished stream says: its Info frame and the frames
/// of sound behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stream {
    /// The Info frame, as it is.
    pub info: Vec<u8>,
    /// The first frame of sound's header, whose mode the Info frame takes.
    pub first: Option<[u8; 4]>,
    /// The frames of sound.
    pub frames: u32,
    /// The samples of each channel one frame holds.
    pub samples_each: u64,
    /// The stream's bytes, the Info frame's included.
    pub bytes: u32,
    /// The table of seek points: the share of the sound's bytes ahead of
    /// each hundredth of its frames, in 256ths.
    pub seek_points: [u8; SEEK_POINTS],
    /// LAME's checksum of the frames of sound.
    pub checksum: u16,
}

/// Why a recording's Info frame could not be filled.
#[derive(Debug, thiserror::Error)]
pub enum Unfinished {
    /// The file could not be read.
    #[error("the recording could not be read")]
    Read(#[source] std::io::Error),
    /// The file could not be written.
    #[error("the recording's first frame could not be written")]
    Written(#[source] std::io::Error),
    /// The file does not begin with an Info frame.
    #[error("the recording does not begin with its Info frame")]
    NoInfo,
    /// No frame begins where the one before it ends.
    #[error("no MPEG audio frame begins at byte {at}")]
    Unsynchronised {
        /// Where the frame should begin.
        at: u64,
    },
    /// A frame ends beyond the file's end.
    #[error("the frame at byte {at} is cut off")]
    Cut {
        /// Where the frame begins.
        at: u64,
    },
    /// A frame of another version, rate or layout than the Info frame's.
    #[error("the frame at byte {at} is of another rate or layout than the first")]
    Mixed {
        /// Where the frame begins.
        at: u64,
    },
    /// More frames or bytes than Xing's fields count.
    #[error("the recording is longer than an Info frame counts")]
    Long,
    /// The frames cannot hold the samples behind the encoder's delay, or
    /// hold more padding than LAME's tag says.
    #[error("{frames} frames do not hold {samples} samples behind the encoder's delay")]
    Samples {
        /// The frames of sound.
        frames: u32,
        /// The samples the encoder took.
        samples: u64,
    },
    /// The Info frame has no room for LAME's tag.
    #[error("the Info frame of {length} bytes has no room for its fields")]
    Small {
        /// Its length.
        length: usize,
    },
}

/// Reads exactly `buffer.len()` bytes of `reader`: whether there were any,
/// none where it ended before the first, and the frame at `at` cut off
/// where it ended inside.
fn whole(reader: &mut impl Read, buffer: &mut [u8], at: u64) -> Result<bool, Unfinished> {
    let mut read = 0;
    while read < buffer.len() {
        match reader.read(&mut buffer[read..]) {
            Ok(0) if read == 0 => return Ok(false),
            Ok(0) => return Err(Unfinished::Cut { at }),
            Ok(count) => read += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(Unfinished::Read(error)),
        }
    }
    Ok(true)
}

/// The finished stream `reader` holds, read once from its first byte to
/// its last: its Info frame, then every frame of sound, each of the Info
/// frame's version, rate and layout, the last ending with the stream.
///
/// # Errors
///
/// [`Unfinished`]: the stream not readable, not beginning with an Info
/// frame, a frame not where one should be, cut off or of another kind, or
/// a stream longer than Xing's fields count.
pub fn read(reader: &mut impl Read) -> Result<Stream, Unfinished> {
    let mut header = [0; 4];
    if !whole(reader, &mut header, 0)? {
        return Err(Unfinished::NoInfo);
    }
    let first = frame(header).ok_or(Unfinished::NoInfo)?;
    let mut info = vec![0; first.length];
    info[..4].copy_from_slice(&header);
    if !whole(reader, &mut info[4..], 0)? {
        return Err(Unfinished::Cut { at: 0 });
    }
    let xing = xing_start(&first);
    if !matches!(info.get(xing..xing + 4), Some(b"Xing" | b"Info")) {
        return Err(Unfinished::NoInfo);
    }
    let mut at = u64::try_from(first.length).map_err(|_| Unfinished::Long)?;
    let mut starts: Vec<u64> = Vec::new();
    let mut checksum = 0;
    let mut first_of_sound = None;
    let mut body = Vec::new();
    loop {
        if !whole(reader, &mut header, at)? {
            break;
        }
        let read = frame(header).ok_or(Unfinished::Unsynchronised { at })?;
        if (read.version, read.rate, read.mono) != (first.version, first.rate, first.mono) {
            return Err(Unfinished::Mixed { at });
        }
        body.resize(read.length - 4, 0);
        if !whole(reader, &mut body, at)? {
            return Err(Unfinished::Cut { at });
        }
        checksum = crc16(&body, crc16(&header, checksum));
        first_of_sound.get_or_insert(header);
        starts.push(at);
        at += u64::try_from(read.length).map_err(|_| Unfinished::Long)?;
    }
    let frames = u32::try_from(starts.len()).map_err(|_| Unfinished::Long)?;
    let bytes = u32::try_from(at).map_err(|_| Unfinished::Long)?;
    let info_length = u64::try_from(first.length).map_err(|_| Unfinished::Long)?;
    let sound = at - info_length;
    let mut seek_points = [0; SEEK_POINTS];
    for (point, entry) in seek_points.iter_mut().enumerate() {
        let index = point * starts.len() / SEEK_POINTS;
        let ahead = starts.get(index).map_or(sound, |start| start - info_length);
        *entry = u8::try_from((ahead * 256).checked_div(sound).unwrap_or(0)).unwrap_or(u8::MAX);
    }
    Ok(Stream {
        info,
        first: first_of_sound,
        frames,
        samples_each: first.samples,
        bytes,
        seek_points,
        checksum,
    })
}

/// The Info frame of `stream`, whose encoder took `samples` samples of
/// each channel: the frame as it was -- its length, version, rate and bit
/// rate -- its mode the first frame of sound's, as LAME takes it
/// (`VbrTag.c` lines 308 to 322); Xing's tag, the flags, the frames of
/// sound -- not the Info frame itself -- the stream's bytes and the seek
/// points; then LAME's tag: the version, the encoder's delay
/// ([`ENCODER_DELAY`]) and the padding the frames hold behind the samples,
/// the stream's length, the frames' checksum, and the tag's checksum of
/// every byte of the frame ahead of it (`VbrTag.c` lines 1000 to 1007 and
/// 852 to 858). What else LAME's tag can say -- its method, low-pass, gain
/// and preset -- is zero: not known here.
///
/// # Errors
///
/// [`Unfinished::Small`] where the Info frame has no room for LAME's tag,
/// and [`Unfinished::Samples`] where the frames do not hold `samples`
/// behind the delay, or with more padding than the tag says.
pub fn filled(stream: &Stream, samples: u64) -> Result<Vec<u8>, Unfinished> {
    let length = stream.info.len();
    let read = stream
        .info
        .first_chunk::<4>()
        .copied()
        .and_then(frame)
        .ok_or(Unfinished::NoInfo)?;
    let tag = tag_start(&read);
    if length < tag + LAME_TAG {
        return Err(Unfinished::Small { length });
    }
    let refused = Unfinished::Samples {
        frames: stream.frames,
        samples,
    };
    let padding = (u64::from(stream.frames) * stream.samples_each)
        .checked_sub(ENCODER_DELAY + samples)
        .filter(|padding| *padding <= LONGEST_PADDING)
        .ok_or(refused)?;
    let mut info = vec![0; length];
    info[..4].copy_from_slice(&stream.info[..4]);
    info[3] = stream.first.map_or(stream.info[3], |first| first[3]);
    let mut at = xing_start(&read);
    let mut put = |bytes: &[u8]| {
        info[at..at + bytes.len()].copy_from_slice(bytes);
        at += bytes.len();
    };
    put(XING);
    put(&FLAGS.to_be_bytes());
    put(&stream.frames.to_be_bytes());
    put(&stream.bytes.to_be_bytes());
    put(&stream.seek_points);
    put(VERSION);
    // The revision and method, the low-pass, the peak, the two replay
    // gains, the flags and the bit rate: not known here.
    put(&[0; 1 + 1 + 4 + 2 + 2 + 1 + 1]);
    // The delay and the padding, twelve bits each.
    let delay_and_padding = (ENCODER_DELAY << 12) | padding;
    put(&delay_and_padding.to_be_bytes()[5..]);
    // The misc byte, the gain, the preset: not known here.
    put(&[0; 1 + 1 + 2]);
    put(&stream.bytes.to_be_bytes());
    put(&stream.checksum.to_be_bytes());
    let checksum = crc16(&info[..at], 0);
    info[at..at + 2].copy_from_slice(&checksum.to_be_bytes());
    Ok(info)
}

/// Fills the Info frame of the finished stream `file`, whose encoder took
/// `samples` samples of each channel, in place: one read of the stream,
/// then the frame written over itself, its length the same.
///
/// # Errors
///
/// [`Unfinished`]: the stream not read whole or not as [`read`] and
/// [`filled`] take it, or the frame not written.
pub fn finish<F: Read + Write + Seek>(file: &mut F, samples: u64) -> Result<(), Unfinished> {
    file.seek(SeekFrom::Start(0)).map_err(Unfinished::Read)?;
    let stream = read(&mut std::io::BufReader::new(&mut *file))?;
    let info = filled(&stream, samples)?;
    file.seek(SeekFrom::Start(0))
        .and_then(|_| file.write_all(&info))
        .and_then(|()| file.flush())
        .map_err(Unfinished::Written)
}

/// LAME's CRC-16 of `bytes`, carried on from `checksum`: the polynomial
/// x^16 + x^15 + x^2 + 1, its bits taken least significant first, as
/// LAME's table is (`VbrTag.c` lines 76 to 113 and 581 to 589).
#[must_use]
pub fn crc16(bytes: &[u8], checksum: u16) -> u16 {
    bytes.iter().fold(checksum, |checksum, byte| {
        (0..8).fold(checksum ^ u16::from(*byte), |checksum, _| {
            if checksum & 1 == 1 {
                (checksum >> 1) ^ 0xa001
            } else {
                checksum >> 1
            }
        })
    })
}
