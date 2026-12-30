// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `filter::dct` (`find_sof_marker` and
// `maybe_patch_jpeg_dimensions`) at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the walk generalised to every marker before the scan, the Adobe marker's
// transform and the frame's sampling read by it, a frame of no height
// restated, the size taken as non-zero sixteen-bit sides and the copy's
// bytes reserved from a budget are atomos's own.

//! The markers of a JPEG's header that the decoder does not say: where
//! its frame header stands and how its components are sampled, and its
//! Adobe `APP14` marker's transform code (Adobe's Technical Note 5116) --
//! and a JPEG's frame restated at a smaller size, or at a height where it
//! states none.

use std::borrow::Cow;
use std::num::NonZeroU16;
use std::ops::Deref;

use atomos_budget::{Budget, Reservation};

use crate::Error;

/// A JPEG's bytes, as given or as a copy whose frame states another size.
#[derive(Debug)]
pub struct Restated<'d> {
    data: Cow<'d, [u8]>,
    /// The copy's bytes, held of the budget it was made on.
    _copy: Option<Reservation>,
}

impl Deref for Restated<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.data
    }
}

impl<'d> From<&'d [u8]> for Restated<'d> {
    /// `data` as given.
    fn from(data: &'d [u8]) -> Self {
        Self {
            data: Cow::Borrowed(data),
            _copy: None,
        }
    }
}

impl Restated<'_> {
    /// Whether the bytes are a copy whose frame states another size than
    /// the data given.
    #[must_use]
    pub fn is_copy(&self) -> bool {
        matches!(self.data, Cow::Owned(_))
    }
}

/// `data` with its frame read at `width` by `height` where the size its
/// frame header states covers a larger area -- as hayro and pdf.js read a
/// JPEG whose producer wrote a frame larger than its image (ISO 32000-2
/// section 7.4.8 knows no such frame) -- or at `height` where the frame
/// states none, its height said by a DNL marker after the first scan
/// (T.81 B.2.5), which the image's size says before it; such a frame
/// keeps its width, which decides how its rows of blocks are read. A copy,
/// whose bytes are reserved from `budget`, with the frame header's sides
/// written over. Data whose frame states a height and no larger area, or
/// that hold no frame header, are given as they are.
///
/// # Errors
///
/// [`Error::Stopped`] where `budget` refuses the copy's bytes.
pub fn restated<'d>(
    data: &'d [u8],
    width: NonZeroU16,
    height: NonZeroU16,
    budget: &Budget,
) -> Result<Restated<'d>, Error> {
    let given = || Restated::from(data);
    let Some(frame) = frame_marker(data) else {
        return Ok(given());
    };
    // The frame's marker (2 bytes), its length (2) and its precision (1).
    let (height_at, width_at) = (frame.saturating_add(5), frame.saturating_add(7));
    let (Some(stated_height), Some(stated_width)) = (side(data, height_at), side(data, width_at))
    else {
        return Ok(given());
    };
    let written: &[(usize, NonZeroU16)] = if stated_height == 0 {
        &[(height_at, height)]
    } else if u64::from(stated_width) * u64::from(stated_height)
        > u64::from(width.get()) * u64::from(height.get())
    {
        &[(height_at, height), (width_at, width)]
    } else {
        return Ok(given());
    };
    let reservation = budget.reserve(u64::try_from(data.len()).unwrap_or(u64::MAX))?;
    let mut copy = data.to_vec();
    for &(at, value) in written {
        // `side` read both bytes at `at`: they are there to write.
        for (byte, side) in copy.iter_mut().skip(at).zip(value.get().to_be_bytes()) {
            *byte = side;
        }
    }
    Ok(Restated {
        data: Cow::Owned(copy),
        _copy: Some(reservation),
    })
}

/// The two bytes at `at`, big-endian, where `data` holds both.
fn side(data: &[u8], at: usize) -> Option<u16> {
    data.get(at..at.saturating_add(2))
        .and_then(|bytes| <[u8; 2]>::try_from(bytes).ok())
        .map(u16::from_be_bytes)
}

/// The offset of the first start-of-frame marker (SOF0 to SOF15 but DHT,
/// JPG and DAC; T.81 Table B.1): the frame the decoder reads.
fn frame_marker(data: &[u8]) -> Option<usize> {
    header(data)
        .find(|&(_, marker)| matches!(marker, 0xC0..=0xCF) && !matches!(marker, 0xC4 | 0xC8 | 0xCC))
        .map(|(at, _)| at)
}

/// The transform code of the last Adobe `APP14` marker before the scan,
/// the one the decoder reads too: its segment's identifier `Adobe`, then
/// its version, two flag words and the code (Adobe's Technical Note 5116:
/// 0 none, 1 YCbCr, 2 YCCK).
pub(crate) fn adobe_transform(data: &[u8]) -> Option<u8> {
    header(data)
        .filter(|&(at, marker)| {
            marker == 0xEE && data.get(at.saturating_add(4)..at.saturating_add(9)) == Some(b"Adobe")
        })
        .last()
        .and_then(|(at, _)| data.get(at.saturating_add(15)).copied())
}

/// The components the first scan holds (T.81 B.2.3), 0 where `data` hold
/// no scan header.
pub(crate) fn first_scan_components(data: &[u8]) -> u8 {
    header(data)
        .find(|&(_, marker)| marker == 0xDA)
        .and_then(|(at, _)| data.get(at.saturating_add(4)).copied())
        .unwrap_or(0)
}

/// Whether `data` end with the end-of-image marker every JPEG ends with
/// (T.81 B.2.1), past the white space and the NUL bytes a PDF stream's
/// stated length may take in after it (ISO 32000-2 7.3.4.2).
pub(crate) fn ends_with_end_of_image(data: &[u8]) -> bool {
    let end = data
        .iter()
        .rposition(|byte| !matches!(byte, b'\0' | b'\t' | b'\n' | b'\x0C' | b'\r' | b' '))
        .map_or(0, |last| last + 1);
    data.get(..end)
        .is_some_and(|kept| kept.ends_with(&[0xFF, END_OF_IMAGE]))
}

/// The end-of-image marker's code (T.81 Table B.1).
const END_OF_IMAGE: u8 = 0xD9;

/// The bytes of the segments whose bodies the decoder keeps a copy of
/// wherever it reads them -- before the first scan, between two scans,
/// after the last and, its damage concealed, within a scan's data: every
/// `APP1` (Exif and XMP, extended XMP's parts too), `APP2` (ICC profiles'
/// chunks, a gain map's metadata, a multi-picture index) and `APP13`
/// (IPTC) segment of the stream, by the lengths they state.
pub(crate) fn kept_segments(data: &[u8]) -> u64 {
    markers(data, Reach::Stream)
        .filter(|&(_, marker)| matches!(marker, 0xE1 | 0xE2 | 0xED))
        .map(|(at, _)| u64::from(side(data, at.saturating_add(2)).unwrap_or(0)))
        .sum()
}

/// How far a walk over the markers goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// To the first scan's marker: the header the decoder reads before it
    /// decodes.
    Header,
    /// Through every scan's data to the end of image: every marker the
    /// decoder may read as it decodes.
    Stream,
}

/// The markers of `data` up to its first scan's, walked as the decoder
/// walks its header (`markers`).
fn header(data: &[u8]) -> impl Iterator<Item = (usize, u8)> + '_ {
    markers(data, Reach::Header)
}

/// The markers of `data` as far as `reach` goes, each its offset and its
/// code, walked as the decoder walks them: past the start of image, every
/// byte that is no marker passed over; fill bytes (`FF`) and stuffed zeros
/// after a marker's `FF` passed over too, a code after a zero being no
/// marker's (T.81 B.1.1.2, F.1.2.3); every marker's segment skipped by its
/// length, but a scan's data, read byte by byte for the next marker, and a
/// restart marker within it, which has no length. An end of image ends the
/// walk, as it ends the decoder's reading.
fn markers(data: &[u8], reach: Reach) -> impl Iterator<Item = (usize, u8)> + '_ {
    let mut at = if data.starts_with(&[0xFF, 0xD8]) {
        2
    } else {
        0
    };
    let mut last = 0_u8;
    let mut ended = false;
    let mut scanning = false;
    std::iter::from_fn(move || {
        while !ended {
            let mut code = *data.get(at)?;
            at += 1;
            if (code == 0xFF || code == 0x00) && last == 0xFF {
                while code == 0xFF || code == 0x00 {
                    last = code;
                    code = *data.get(at)?;
                    at += 1;
                }
            }
            if last != 0xFF {
                last = code;
                if code != 0xFF {
                    // No byte before the next `FF` is a marker's: a scan's
                    // data, megabytes long, are passed over at once, and
                    // within them an `FF` stuffed with a zero, a datum's.
                    at = data
                        .get(at..)
                        .and_then(|rest| next_marker(rest, scanning))
                        .map_or(data.len(), |next| at.saturating_add(next));
                }
                continue;
            }
            last = code;
            // The marker's `FF` stands before its code, which was read.
            let marker = at - 2;
            match code {
                0xD9 => return None,
                0xDA if reach == Reach::Header => ended = true,
                0xD0..=0xD7 if scanning => {}
                _ => {
                    scanning |= code == 0xDA;
                    at = at.saturating_add(usize::from(side(data, at).unwrap_or(0)));
                }
            }
            return Some((marker, code));
        }
        None
    })
}

/// The offset of the first `FF` of `bytes` that may begin a marker: in a
/// scan's data (`scanning`), none followed by a stuffed zero (T.81
/// F.1.2.3), which is a datum's.
fn next_marker(bytes: &[u8], scanning: bool) -> Option<usize> {
    let mut from = 0_usize;
    loop {
        let at = from.saturating_add(next_fill(bytes.get(from..)?)?);
        if !(scanning && bytes.get(at.saturating_add(1)) == Some(&0x00)) {
            return Some(at);
        }
        from = at.saturating_add(2);
    }
}

/// The offset of the first `FF` of `bytes`, read 32 bytes at a time: a
/// word's byte is `FF` where its complement's is zero, and the lowest byte
/// the zero-byte test flags -- its borrow running upward alone -- is the
/// first zero.
fn next_fill(bytes: &[u8]) -> Option<usize> {
    let (blocks, rest) = bytes.as_chunks::<32>();
    for (index, block) in blocks.iter().enumerate() {
        let flags = block.as_chunks::<8>().0.iter().map(|word| fills(*word));
        // Or-ed first, so that a block of no `FF`, nearly every one of a
        // scan's data, costs one test.
        if flags.clone().fold(0, |any, flag| any | flag) != 0 {
            let first = flags
                .enumerate()
                .find(|&(_, flag)| flag != 0)
                .map_or(0, |(word, flag)| {
                    word.saturating_mul(8)
                        .saturating_add(usize::try_from(flag.trailing_zeros() / 8).unwrap_or(0))
                });
            return Some(index.saturating_mul(32).saturating_add(first));
        }
    }
    rest.iter()
        .position(|&byte| byte == 0xFF)
        .map(|at| blocks.len().saturating_mul(32).saturating_add(at))
}

/// The high bit of each byte of `word`, read little-endian, whose first
/// flagged byte is its first `FF`.
fn fills(word: [u8; 8]) -> u64 {
    const ONES: u64 = 0x0101_0101_0101_0101;
    const HIGHS: u64 = 0x8080_8080_8080_8080;
    let complement = !u64::from_le_bytes(word);
    complement.wrapping_sub(ONES) & !complement & HIGHS
}
