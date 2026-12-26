// SPDX-License-Identifier: Apache-2.0

//! A stream's sequence header rewritten, as a broken or hostile file
//! writes it: AV1's `sequence_header_obu` (AV1, section 5.5) read far
//! enough to find the fields a test sets -- the colour description and
//! the chroma sample position of `color_config`, the largest picture's
//! width and height -- and written again with one of them set, every other
//! bit as it was, the header's trailing bits and its OBU's size written
//! anew. The colour description is written where the header has none,
//! with the other two of its three code points unspecified (2), as AV1
//! reads a header without one. A file is rewritten in IVF, whose frame
//! sizes are written anew too; a Matroska file's sequence headers lie in
//! its codec's private data and in blocks whose sizes its elements nest,
//! and it is left as it is.

/// A field of a sequence header a rewrite sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Field {
    /// `color_primaries`, eight bits.
    Primaries,
    /// `transfer_characteristics`, eight bits.
    Transfer,
    /// `matrix_coefficients`, eight bits.
    Matrix,
    /// `chroma_sample_position`, two bits, which a header of 4:2:0 alone
    /// carries.
    ChromaPosition,
    /// `max_frame_width_minus_1` and one, in as many bits as it takes.
    Width,
    /// `max_frame_height_minus_1` and one, in as many bits as it takes.
    Height,
}

/// The type of a sequence header's OBU (AV1, section 6.2.2).
const SEQUENCE_HEADER: u8 = 1;

/// An IVF file's signature (its first four bytes).
const IVF: &[u8; 4] = b"DKIF";

/// The bytes of an IVF frame's header: its size, then its time.
const FRAME_HEADER: usize = 12;

/// A reader of a payload's bits, the most significant first, as AV1
/// writes them.
struct Bits<'a> {
    /// The payload.
    bytes: &'a [u8],
    /// The next bit's place.
    at: usize,
}

impl Bits<'_> {
    /// The next `count` bits, as `f(n)` reads them; `None` past the end.
    fn read(&mut self, count: usize) -> Option<u64> {
        let mut value = 0;
        for _ in 0..count {
            let byte = *self.bytes.get(self.at / 8)?;
            value = (value << 1) | u64::from((byte >> (7 - self.at % 8)) & 1);
            self.at += 1;
        }
        Some(value)
    }

    /// The next `uvlc()`.
    fn uvlc(&mut self) -> Option<u64> {
        let mut zeros = 0;
        while self.read(1)? == 0 {
            zeros += 1;
        }
        if zeros >= 32 {
            return Some(u64::from(u32::MAX));
        }
        Some(self.read(zeros)? + (1 << zeros) - 1)
    }
}

/// Where a sequence header's rewritable fields lie, in bits from its
/// payload's start, and what its colour description says.
struct Layout {
    /// `frame_width_bits_minus_1`, then `frame_height_bits_minus_1`, four
    /// bits each.
    sizes_bits: usize,
    /// `max_frame_width_minus_1` and how many bits it has.
    width: (usize, usize),
    /// `max_frame_height_minus_1` and how many bits it has.
    height: (usize, usize),
    /// `color_description_present_flag`.
    description: usize,
    /// The colour description's three code points, unspecified where the
    /// header has none.
    coded: [u64; 3],
    /// `chroma_sample_position`, where the header has it.
    chroma: Option<usize>,
    /// The end of what the header says: where its trailing bits begin.
    end: usize,
}

/// The colour description of sRGB (BT.709's primaries, sRGB's transfer,
/// the identity matrix), after which `color_config` reads otherwise.
const SRGB: [u64; 3] = [1, 13, 0];

/// What `payload`, a sequence header's, lays out; `None` where it is not
/// one this reads to its end.
#[expect(
    clippy::too_many_lines,
    reason = "one function reads the header in AV1's order, section 5.5 line by line"
)]
fn layout(payload: &[u8]) -> Option<Layout> {
    let mut bits = Bits {
        bytes: payload,
        at: 0,
    };
    let profile = bits.read(3)?;
    let _still = bits.read(1)?;
    let reduced = bits.read(1)? == 1;
    if reduced {
        bits.read(5)?;
    } else {
        let mut model = None;
        if bits.read(1)? == 1 {
            bits.read(64)?;
            if bits.read(1)? == 1 {
                bits.uvlc()?;
            }
            if bits.read(1)? == 1 {
                let delay = usize::try_from(bits.read(5)?).ok()? + 1;
                bits.read(42)?;
                model = Some(delay);
            }
        }
        let display = bits.read(1)? == 1;
        let points = bits.read(5)? + 1;
        for _ in 0..points {
            bits.read(12)?;
            if bits.read(5)? > 7 {
                bits.read(1)?;
            }
            if let Some(delay) = model
                && bits.read(1)? == 1
            {
                bits.read(2 * delay + 1)?;
            }
            if display && bits.read(1)? == 1 {
                bits.read(4)?;
            }
        }
    }
    let sizes_bits = bits.at;
    let width_bits = usize::try_from(bits.read(4)?).ok()? + 1;
    let height_bits = usize::try_from(bits.read(4)?).ok()? + 1;
    let width = (bits.at, width_bits);
    bits.read(width_bits)?;
    let height = (bits.at, height_bits);
    bits.read(height_bits)?;
    if !reduced && bits.read(1)? == 1 {
        bits.read(7)?;
    }
    bits.read(3)?;
    if !reduced {
        bits.read(4)?;
        let order = bits.read(1)? == 1;
        if order {
            bits.read(2)?;
        }
        let tools = if bits.read(1)? == 1 { 2 } else { bits.read(1)? };
        if tools > 0 && bits.read(1)? == 0 {
            bits.read(1)?;
        }
        if order {
            bits.read(3)?;
        }
    }
    bits.read(3)?;
    let high = bits.read(1)? == 1;
    let twelve = profile == 2 && high && bits.read(1)? == 1;
    let monochrome = profile != 1 && bits.read(1)? == 1;
    let description = bits.at;
    let coded = if bits.read(1)? == 1 {
        [bits.read(8)?, bits.read(8)?, bits.read(8)?]
    } else {
        [2, 2, 2]
    };
    let mut chroma = None;
    if monochrome {
        bits.read(1)?;
    } else if coded != SRGB {
        bits.read(1)?;
        let subsampled = match profile {
            0 => (true, true),
            1 => (false, false),
            _ if twelve => {
                let across = bits.read(1)? == 1;
                (across, across && bits.read(1)? == 1)
            }
            _ => (true, false),
        };
        if subsampled == (true, true) {
            chroma = Some(bits.at);
            bits.read(2)?;
        }
    }
    if !monochrome {
        bits.read(1)?;
    }
    bits.read(1)?;
    let end = bits.at;
    // The trailing bits: a one, then nothing but noughts.
    (bits.read(1)? == 1).then_some(())?;
    while bits.at < payload.len() * 8 {
        (bits.read(1)? == 0).then_some(())?;
    }
    Some(Layout {
        sizes_bits,
        width,
        height,
        description,
        coded,
        chroma,
        end,
    })
}

/// A writer of bits, the most significant first.
#[derive(Default)]
struct Written {
    /// The bits written, one a `bool`.
    bits: Vec<bool>,
}

impl Written {
    /// `value`'s low `count` bits.
    fn write(&mut self, value: u64, count: usize) {
        for place in (0..count).rev() {
            self.bits.push((value >> place) & 1 == 1);
        }
    }

    /// `payload`'s bits from `from` to `to`.
    fn copy(&mut self, payload: &[u8], from: usize, to: usize) {
        for at in from..to {
            self.bits.push((payload[at / 8] >> (7 - at % 8)) & 1 == 1);
        }
    }

    /// The bits, ended by AV1's trailing bits, as bytes.
    fn ended(mut self) -> Vec<u8> {
        self.bits.push(true);
        while self.bits.len() % 8 != 0 {
            self.bits.push(false);
        }
        self.bits
            .chunks(8)
            .map(|byte| {
                byte.iter()
                    .fold(0, |value, &bit| (value << 1) | u8::from(bit))
            })
            .collect()
    }
}

/// The fewest bits `value` is written in: one at least.
fn width_of(value: u64) -> usize {
    usize::try_from(value.bit_width()).unwrap_or(64).max(1)
}

/// `payload`, a sequence header's, with `field` set to `value`; `None`
/// where it is no header this reads, where it has no such field -- a
/// chroma sample position outside 4:2:0 -- where the value does not fit
/// the field, and where the colour description says or would say sRGB,
/// after which the header reads otherwise.
#[must_use]
pub(crate) fn rewritten(payload: &[u8], field: Field, value: u32) -> Option<Vec<u8>> {
    let laid = layout(payload)?;
    let value = u64::from(value);
    let mut out = Written::default();
    match field {
        Field::Width | Field::Height => {
            let size = value.checked_sub(1).filter(|size| *size < 1 << 16)?;
            let bits = width_of(size);
            let (width, height) = (laid.width, laid.height);
            let ((width_bits, width_value), (height_bits, height_value)) = if field == Field::Width
            {
                ((bits, size), (height.1, read(payload, height)))
            } else {
                ((width.1, read(payload, width)), (bits, size))
            };
            out.copy(payload, 0, laid.sizes_bits);
            out.write(u64::try_from(width_bits - 1).ok()?, 4);
            out.write(u64::try_from(height_bits - 1).ok()?, 4);
            out.write(width_value, width_bits);
            out.write(height_value, height_bits);
            out.copy(payload, height.0 + height.1, laid.end);
        }
        Field::ChromaPosition => {
            let at = laid.chroma.filter(|_| value < 4)?;
            out.copy(payload, 0, at);
            out.write(value, 2);
            out.copy(payload, at + 2, laid.end);
        }
        Field::Primaries | Field::Transfer | Field::Matrix => {
            let mut coded = laid.coded;
            let place = [Field::Primaries, Field::Transfer, Field::Matrix]
                .iter()
                .position(|each| *each == field)?;
            coded[place] = u64::from(u8::try_from(value).ok()?);
            (laid.coded != SRGB && coded != SRGB).then_some(())?;
            let described = read(payload, (laid.description, 1)) == 1;
            out.copy(payload, 0, laid.description);
            out.write(1, 1);
            for code in coded {
                out.write(code, 8);
            }
            let after = laid.description + if described { 25 } else { 1 };
            out.copy(payload, after, laid.end);
        }
    }
    Some(out.ended())
}

/// The value of the bits `(at, count)` of `payload`.
fn read(payload: &[u8], (at, count): (usize, usize)) -> u64 {
    let mut bits = Bits { bytes: payload, at };
    bits.read(count).unwrap_or(0)
}

/// A LEB128 number of `bytes` and the bytes it takes; `None` where it does
/// not end within eight bytes (AV1, section 4.10.5).
fn leb128(bytes: &[u8]) -> Option<(usize, usize)> {
    let mut value = 0_usize;
    for (place, byte) in bytes.iter().take(8).enumerate() {
        value |= usize::from(byte & 0x7f) << (7 * place);
        if byte & 0x80 == 0 {
            return Some((value, place + 1));
        }
    }
    None
}

/// `value` written as LEB128.
fn leb128_written(mut value: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        let byte = u8::try_from(value & 0x7f).unwrap_or(0);
        value >>= 7;
        if value == 0 {
            bytes.push(byte);
            return bytes;
        }
        bytes.push(byte | 0x80);
    }
}

/// `unit`, a temporal unit's OBUs, with `field` set to `value` in each
/// sequence header that has it and each such OBU's size written anew;
/// every other OBU, and what follows one whose size does not read, as it
/// was.
#[must_use]
pub(crate) fn unit_rewritten(unit: &[u8], field: Field, value: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(unit.len() + 4);
    let mut rest = unit;
    while let Some(&header) = rest.first() {
        let extended = header & 0b100 != 0;
        let sized = header & 0b10 != 0;
        let start = 1 + usize::from(extended);
        let Some((size, said)) = (if sized {
            rest.get(start..).and_then(leb128)
        } else {
            Some((rest.len().saturating_sub(start), 0))
        })
        .filter(|(size, said)| start + said + size <= rest.len()) else {
            break;
        };
        let payload = &rest[start + said..start + said + size];
        let kind = (header >> 3) & 0b1111;
        match (kind == SEQUENCE_HEADER)
            .then(|| rewritten(payload, field, value))
            .flatten()
        {
            Some(changed) => {
                out.extend_from_slice(&rest[..start]);
                if sized {
                    out.extend(leb128_written(changed.len()));
                }
                out.extend(changed);
            }
            None => out.extend_from_slice(&rest[..start + said + size]),
        }
        rest = &rest[start + said + size..];
    }
    out.extend_from_slice(rest);
    out
}

/// An IVF file's header and its frames, each a temporal unit; `None`
/// where `file` is no IVF file whose frames all read.
#[must_use]
pub(crate) fn ivf(file: &[u8]) -> Option<(&[u8], Vec<&[u8]>)> {
    let length = usize::from(u16::from_le_bytes([*file.get(6)?, *file.get(7)?]));
    (file.starts_with(IVF) && length <= file.len()).then_some(())?;
    let (header, mut rest) = file.split_at(length);
    let mut frames = Vec::new();
    while !rest.is_empty() {
        let size = rest
            .first_chunk::<4>()
            .map(|size| u32::from_le_bytes(*size))?;
        let end = FRAME_HEADER + usize::try_from(size).ok()?;
        frames.push(rest.get(FRAME_HEADER..end)?);
        rest = &rest[end..];
    }
    Some((header, frames))
}

/// `file` with `field` set to `value` in every sequence header that has
/// it: an IVF file's frames rewritten and their sizes written anew, any
/// other file as it is.
#[must_use]
pub(crate) fn file_rewritten(file: &[u8], field: Field, value: u32) -> Vec<u8> {
    let Some((header, frames)) = ivf(file) else {
        return file.to_vec();
    };
    let mut out = header.to_vec();
    let mut rest = &file[header.len()..];
    for frame in frames {
        let changed = unit_rewritten(frame, field, value);
        let size = u32::try_from(changed.len()).unwrap_or(u32::MAX);
        out.extend(size.to_le_bytes());
        out.extend_from_slice(&rest[4..FRAME_HEADER]);
        out.extend(changed);
        rest = &rest[FRAME_HEADER + frame.len()..];
    }
    out
}
