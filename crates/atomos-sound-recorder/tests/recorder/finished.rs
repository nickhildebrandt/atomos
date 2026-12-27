// SPDX-License-Identifier: GPL-3.0-or-later

//! What a finished recording's file says of its length, read by the
//! containers' own specifications, independently of `GStreamer`'s muxers
//! and parsers: FLAC's `STREAMINFO` (RFC 9639 section 8.2), Ogg's pages
//! (RFC 3533 section 6) and Opus's identification header (RFC 7845
//! section 5.1), and MP3's frames (ISO/IEC 11172-3 and 13818-3) with the
//! Info frame and LAME's tag ahead of them; and the samples a file's
//! frames decode to, by the codec's own decoder.

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use atomos_testkit::timeout::Timeout;
use gstreamer::prelude::*;

/// FLAC's `STREAMINFO`: the count of samples a channel holds -- none
/// where it is unknown -- and the MD5 signature of the samples.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StreamInfo {
    /// The samples of each channel.
    pub(crate) samples: u64,
    /// The MD5 digest of the decoded samples.
    pub(crate) signature: Vec<u8>,
}

/// The `STREAMINFO` of the FLAC file `file`: "fLaC", the block's header --
/// its type 0, the bit of the last block either way -- then its 34 bytes,
/// whose 36 bits of the count of samples end at its 18th byte, and whose
/// 16 bytes of the signature follow.
pub(crate) fn stream_info(file: &[u8]) -> StreamInfo {
    assert_eq!(file.get(..4), Some(&b"fLaC"[..]), "a FLAC stream");
    assert_eq!(
        file.get(4).map(|header| header & 0x7f),
        Some(0),
        "STREAMINFO first"
    );
    let body = file
        .get(8..42)
        .unwrap_or_else(|| panic!("a STREAMINFO of {} bytes", file.len()));
    let samples = body[14..18]
        .iter()
        .fold(u64::from(body[13] & 0x0f), |count, &byte| {
            (count << 8) | u64::from(byte)
        });
    StreamInfo {
        samples,
        signature: body[18..34].to_vec(),
    }
}

/// One page of an Ogg stream: its header's flags and granule position,
/// and its data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Page {
    /// Whether it is the stream's last (the header type's bit 2).
    pub(crate) last: bool,
    /// Its granule position.
    pub(crate) granule: i64,
    /// Its packets' bytes.
    pub(crate) data: Vec<u8>,
}

/// Ogg's checksum of a page (RFC 3533 section 6): the CRC-32 of the
/// generator polynomial 0x04c11db7, its register starting at zero, no bit
/// reflected and nothing added at the end, over the page with its checksum
/// field as zeros.
fn checksum(page: &[u8]) -> u32 {
    page.iter()
        .enumerate()
        .fold(0_u32, |register, (at, &byte)| {
            let byte = if (22..26).contains(&at) { 0 } else { byte };
            (0..8).fold(register ^ (u32::from(byte) << 24), |register, _| {
                if register & 0x8000_0000 == 0 {
                    register << 1
                } else {
                    (register << 1) ^ 0x04c1_1db7
                }
            })
        })
}

/// The pages of the Ogg file `file`, in order, each read whole and held
/// to its checksum: a capture pattern, the version, the header type, the
/// granule position, the serial number, the sequence number, the
/// checksum, the segments' count and their lacing values, then the data.
pub(crate) fn pages(file: &[u8]) -> Vec<Page> {
    let mut pages = Vec::new();
    let mut at = 0;
    while at < file.len() {
        let header = file
            .get(at..at + 27)
            .unwrap_or_else(|| panic!("a page's header cut at {at}"));
        assert_eq!(&header[..4], b"OggS", "a page at {at}");
        let segments = usize::from(header[26]);
        let lacing = file
            .get(at + 27..at + 27 + segments)
            .unwrap_or_else(|| panic!("a page's lacing cut at {at}"));
        let size: usize = lacing.iter().map(|&value| usize::from(value)).sum();
        let start = at + 27 + segments;
        let data = file
            .get(start..start + size)
            .unwrap_or_else(|| panic!("a page's data cut at {at}"));
        assert_eq!(
            checksum(&file[at..start + size]),
            u32::from_le_bytes([header[22], header[23], header[24], header[25]]),
            "the checksum of the page at {at}"
        );
        let mut granule = [0; 8];
        granule.copy_from_slice(&header[6..14]);
        pages.push(Page {
            last: header[5] & 0x04 != 0,
            granule: i64::from_le_bytes(granule),
            data: data.to_vec(),
        });
        at = start + size;
    }
    pages
}

/// The samples at 48 kHz an Opus stream skips at its start, from its
/// identification header, the first page's packet.
pub(crate) fn pre_skip(pages: &[Page]) -> i64 {
    let head = &pages.first().unwrap_or_else(|| panic!("no page")).data;
    assert_eq!(head.get(..8), Some(&b"OpusHead"[..]), "the first packet");
    i64::from(u16::from_le_bytes([head[10], head[11]]))
}

/// An MP3 file's frames: how many there are behind its Info frame, the
/// samples each holds, LAME's checksum of them, and what the Info frame
/// says -- its count of frames and of bytes and its seek points, each
/// where its flags say it holds them, and LAME's tag behind them, where
/// its version begins "LAME".
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Mp3Stream {
    /// The frames of sound behind the Info frame.
    pub(crate) counted: u64,
    /// The samples of each channel one frame holds.
    pub(crate) samples_each: u64,
    /// LAME's checksum of the frames of sound, computed here.
    pub(crate) sound_checksum: u16,
    /// The frames of sound the Info frame says.
    pub(crate) said_frames: Option<u64>,
    /// The bytes the Info frame says.
    pub(crate) said_bytes: Option<u64>,
    /// The Info frame's seek points.
    pub(crate) seek_points: Option<Vec<u8>>,
    /// LAME's tag.
    pub(crate) lame: Option<LameTag>,
}

/// What LAME's tag says of the stream (LAME's `VbrTag.c`, the "Info
/// Tag" of its documentation): the encoder's delay and the padding, twelve
/// bits each, the music's length, its checksum, and whether the tag's own
/// checksum holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LameTag {
    /// The samples the encoder put ahead of the sound.
    pub(crate) delay: u64,
    /// The samples the frames hold behind the sound.
    pub(crate) padding: u64,
    /// The stream's bytes, the Info frame's included.
    pub(crate) music_length: u64,
    /// The checksum of the frames of sound.
    pub(crate) music_checksum: u16,
    /// Whether the tag's checksum is that of every byte of the frame ahead
    /// of it.
    pub(crate) checksum_holds: bool,
}

/// CRC-16/ARC, as LAME's tag takes it: the polynomial 0x8005, reflected,
/// its register starting at zero -- written here bit by bit from the
/// polynomial, apart from the recorder's.
fn crc16(bytes: &[u8], start: u16) -> u16 {
    let mut register = start;
    for &byte in bytes {
        for bit in 0..8 {
            let fed = u16::from((byte >> bit) & 1);
            let top = register & 1;
            register >>= 1;
            if top ^ fed == 1 {
                // 0x8005 with its bits in reverse order.
                register ^= 0xa001;
            }
        }
    }
    register
}

/// The length of the MPEG audio frame of Layer III whose header is
/// `header`, and the samples it holds: from its version, its bit rate's
/// and its sampling rate's indices and its padding bit.
fn frame(header: [u8; 4]) -> (usize, u64) {
    assert_eq!(header[0], 0xff, "a frame's synchronisation");
    assert_eq!(header[1] & 0xe0, 0xe0, "a frame's synchronisation");
    assert_eq!(header[1] & 0x06, 0x02, "Layer III");
    let version = (header[1] >> 3) & 0x03;
    let mpeg1 = version == 0x03;
    let bitrates: [u32; 15] = if mpeg1 {
        [
            0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
        ]
    } else {
        [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160]
    };
    let rates: [u32; 3] = match version {
        0x03 => [44_100, 48_000, 32_000],
        0x02 => [22_050, 24_000, 16_000],
        _ => [11_025, 12_000, 8_000],
    };
    // Index 0 is the free format, whose length no header says; 15 and the
    // rate's 3 are reserved.
    let bitrate = usize::from(header[2] >> 4);
    assert!((1..15).contains(&bitrate), "the bit rate's index {bitrate}");
    let sampling = usize::from((header[2] >> 2) & 0x03);
    assert!(sampling < 3, "the sampling rate's index {sampling}");
    let kilobits = bitrates[bitrate];
    let rate = rates[sampling];
    let padding = u32::from((header[2] >> 1) & 0x01);
    let (coefficient, samples) = if mpeg1 { (144, 1152) } else { (72, 576) };
    let length = coefficient * kilobits * 1000 / rate + padding;
    (
        usize::try_from(length).unwrap_or_else(|_| panic!("a frame of {length} bytes")),
        samples,
    )
}

/// The frames of the MP3 file `file`: the first an Info frame -- its tag
/// "Xing" or "Info" behind the side information, its flags saying which
/// of the frames, the bytes, the seek points and the quality follow, then
/// LAME's tag -- then every frame of sound, counted by walking the frames'
/// headers to the file's end.
pub(crate) fn frames(file: &[u8]) -> Mp3Stream {
    let header = |at: usize| -> [u8; 4] {
        let mut header = [0; 4];
        header.copy_from_slice(
            file.get(at..at + 4)
                .unwrap_or_else(|| panic!("a frame's header cut at {at}")),
        );
        header
    };
    let (first, samples_each) = frame(header(0));
    let xing = &file[..first];
    let tag = xing
        .windows(4)
        .position(|window| window == b"Xing" || window == b"Info")
        .unwrap_or_else(|| panic!("no Info frame first"));
    let word = |at: usize| {
        u64::from(u32::from_be_bytes([
            xing[at],
            xing[at + 1],
            xing[at + 2],
            xing[at + 3],
        ]))
    };
    let flags = word(tag + 4);
    let mut field = tag + 8;
    let mut taken = |flag: u64, length: usize| {
        (flags & flag != 0).then(|| {
            let at = field;
            field += length;
            at
        })
    };
    let said_frames = taken(0x01, 4).map(word);
    let said_bytes = taken(0x02, 4).map(word);
    let seek_points = taken(0x04, 100).map(|at| xing[at..at + 100].to_vec());
    let _quality = taken(0x08, 4);
    let lame = xing
        .get(field..field + 36)
        .filter(|tag| tag.starts_with(b"LAME"))
        .map(|tag| {
            let delay_and_padding = u64::from_be_bytes([0, 0, 0, 0, 0, tag[21], tag[22], tag[23]]);
            LameTag {
                delay: delay_and_padding >> 12,
                padding: delay_and_padding & 0x0fff,
                music_length: u64::from(u32::from_be_bytes([tag[28], tag[29], tag[30], tag[31]])),
                music_checksum: u16::from_be_bytes([tag[32], tag[33]]),
                checksum_holds: crc16(&xing[..field + 34], 0)
                    == u16::from_be_bytes([tag[34], tag[35]]),
            }
        });
    let mut counted = 0;
    let mut at = first;
    let mut sound_checksum = 0;
    while at < file.len() {
        let (length, _) = frame(header(at));
        let whole = file
            .get(at..at + length)
            .unwrap_or_else(|| panic!("the frame at {at} is cut"));
        sound_checksum = crc16(whole, sound_checksum);
        counted += 1;
        at += length;
    }
    assert_eq!(at, file.len(), "the last frame ends with the file");
    Mp3Stream {
        counted,
        samples_each,
        sound_checksum,
        said_frames,
        said_bytes,
        seek_points,
        lame,
    }
}

/// What a file's frames decode to: the samples of each channel, and every
/// sample's bytes in the decoder's order.
#[derive(Debug, Clone, Default)]
pub(crate) struct Decoded {
    /// The samples of each channel.
    pub(crate) samples: u64,
    /// The samples' bytes, interleaved, as the decoder gave them.
    pub(crate) bytes: Vec<u8>,
}

/// The bytes one sample of every channel takes in raw sound's `caps`.
pub(crate) fn frame_bytes(caps: &gstreamer::CapsRef) -> u64 {
    let structure = caps
        .structure(0)
        .unwrap_or_else(|| panic!("caps without a structure: {caps}"));
    let format = structure
        .get::<&str>("format")
        .unwrap_or_else(|error| panic!("{caps}: {}", atomos_error::said(&error)));
    let channels = structure
        .get::<i32>("channels")
        .unwrap_or_else(|error| panic!("{caps}: {}", atomos_error::said(&error)));
    let width = match format {
        "U8" | "S8" => 1,
        "S16LE" | "S16BE" => 2,
        "S24LE" | "S24BE" => 3,
        "S32LE" | "S32BE" | "S24_32LE" | "S24_32BE" | "F32LE" | "F32BE" => 4,
        "F64LE" | "F64BE" => 8,
        other => panic!("a format no test reads: {other}"),
    };
    width * u64::try_from(channels).unwrap_or_else(|_| panic!("{channels} channels"))
}

/// Counts every sample that passes `pad`'s buffers, by the pad's caps,
/// and keeps their bytes where `kept` says so.
pub(crate) fn counting(pad: &gstreamer::Pad, kept: bool) -> Arc<Mutex<Decoded>> {
    let counted = Arc::new(Mutex::new(Decoded::default()));
    let counting = Arc::clone(&counted);
    pad.add_probe(gstreamer::PadProbeType::BUFFER, move |pad, info| {
        if let (Some(buffer), Some(caps)) = (info.buffer(), pad.current_caps()) {
            let map = buffer
                .map_readable()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let mut decoded = counting.lock().unwrap_or_else(PoisonError::into_inner);
            decoded.samples += u64::try_from(map.len()).unwrap_or(0) / frame_bytes(&caps);
            if kept {
                decoded.bytes.extend_from_slice(&map);
            }
        }
        gstreamer::PadProbeReturn::Ok
    });
    counted
}

/// The samples the file at `path` decodes to by the elements of `chain`,
/// from the file to the decoder named `decoder`: run to its end, within
/// an answer's bound.
pub(crate) fn decoded(path: &Path, chain: &str) -> Decoded {
    let description = format!(
        "filesrc location=\"{}\" ! {chain} name=decoder ! fakesink sync=false",
        path.display()
    );
    let pipeline = gstreamer::parse::launch(&description)
        .unwrap_or_else(|error| panic!("{description}: {}", atomos_error::said(&error)))
        .downcast::<gstreamer::Bin>()
        .unwrap_or_else(|_| panic!("{description} is no bin"));
    let decoder = pipeline
        .by_name("decoder")
        .unwrap_or_else(|| panic!("no decoder in {description}"));
    let pad = decoder
        .static_pad("src")
        .unwrap_or_else(|| panic!("the decoder has no source pad"));
    let counted = counting(&pad, true);
    pipeline
        .set_state(gstreamer::State::Playing)
        .unwrap_or_else(|error| panic!("{description}: {}", atomos_error::said(&error)));
    let bus = pipeline.bus().unwrap_or_else(|| panic!("a pipeline's bus"));
    let ended = bus.timed_pop_filtered(
        gstreamer::ClockTime::from_seconds(Timeout::Answer.duration().as_secs()),
        &[gstreamer::MessageType::Eos, gstreamer::MessageType::Error],
    );
    let _ = pipeline.set_state(gstreamer::State::Null);
    match ended.as_ref().map(|message| message.view()) {
        Some(gstreamer::MessageView::Eos(_)) => {}
        other => panic!("{description} did not end: {other:?}"),
    }
    counted
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}
