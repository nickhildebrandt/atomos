// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-QR-1, REQ-QR-3, REQ-QR-4, REQ-QR-5, REQ-QR-6, REQ-QR-7, REQ-QR-9. Technique: fuzz, property. Oracle: relation, specification.
//!
//! A QR symbol's data, written by `atomos-qr`'s one encoder (decision 0333)
//! and read back by its reader (decision 0265), so that the fuzzer reaches
//! the reader's Reed-Solomon correction and segments with every version,
//! level, mask and data -- where a frame's bytes (`read_qr_code`) seldom get
//! past the finder. The input's first byte chooses the version (its low six
//! bits, 1 to 40, a version past 40 taken modulo), the second the level and
//! the mask, the third how many codewords to corrupt; the rest is data.
//!
//! - Where the first byte's high bit is set, the data are the bytes of one
//!   byte segment the encoder writes in the least version that holds them,
//!   at the level asked and the mask of least penalty: a code read of that
//!   version, at that level and mask, has exactly those bytes.
//! - Otherwise they are the symbol's data codewords themselves, padded to
//!   the version's count with the standard's pad codewords, 0xEC and 0x11
//!   in turn, at the level and the mask asked. The target reads the
//!   codewords itself, by ISO/IEC 18004:2015 section 7.4 written out here
//!   and not taken from the reader (`standard`), to a payload's runs and
//!   part or a refusal, and the reader's verdict on the symbol drawn must
//!   be that one: the same runs, bytes and part, or the same refusal.
//!   A copy of it is then damaged and read again, three ways the second
//!   byte's high bits and the bytes after the third choose:
//!   - up to twice the capacity of its blocks' codewords corrupted, in
//!     all (the third byte);
//!   - with the second byte's bit 5, the format information flipped by a
//!     mask of 15 bits in both its copies and the version information by
//!     one of 18 in both of its (section 7.9, 7.10), the next five bytes;
//!   - with its bit 6, seen through a homography -- turned by any angle,
//!     at two to six pixels a module at its centre, tilted toward the
//!     viewer about both axes by up to a fifth --, the next four bytes, the
//!     frame held within 1024 pixels a side.
//!
//!   The damaged copy reads no other payload than the clean one at the
//!   drawn format: the same payload and part, saying at least the
//!   codewords damaged corrected, or a refusal. Where the damage is within
//!   what the symbol corrects -- its codewords at most its capacity, at
//!   most three bits of each information flipped (BCH's three), drawn
//!   upright -- it reads at the drawn format, or is refused as the clean
//!   one is; past it, a format flipped by four bits or more may read as the
//!   format it lands nearest, whose payload is another symbol's (a
//!   version's blocks at a higher level are codewords at a lower one where
//!   their shapes agree, as 6-H's are 6-M's), which is not held. Past
//!   the capacity a block may also land within the correction of another
//!   codeword, which a correct reader reads as that one: the chance no
//!   code removes, at most the sum over i up to t of C(n, i) 255^i in
//!   256^(n - k) -- below one in a billion for every block of the
//!   standard, table 9's misdecode protection codewords lowering the
//!   smallest --, so a failure here past the capacity is first checked for
//!   it.
//!
//! Where the standard leaves a choice, the target's reading decides as the
//! reader's specification (REQ-QR-5, REQ-QR-6) does:
//!
//! - the terminator, 0000, or fewer than four bits left ends the data;
//!   what follows -- the padding bits and the pad codewords, whatever
//!   their values -- is not read;
//! - a structured append header is read only as the data's first four
//!   bits' mode, and refused anywhere else, and where its place is beyond
//!   the last of its parts (section 8.2: the place counts from nought to
//!   the parts less one);
//! - an ECI designator is read in the length its first bits say, `0`,
//!   `10` or `110`, and refused with `111`, above 999 999 or in a longer
//!   form than its value needs; one that names no character set of AIM's
//!   assignments here is refused, as is a second naming another character
//!   set than the first (a second naming the same one is no change);
//! - the character set an ECI names is that of every numeric,
//!   alphanumeric and byte segment after it; a kanji segment's bytes are
//!   Shift JIS whatever came before;
//! - a kanji value is turned back by section 7.4.6's arithmetic -- the
//!   quotient by 0xC0 the high byte, the remainder the low, plus 0x8140
//!   where that is at most 0x9FFC and 0xC140 otherwise -- and never
//!   refused, also where no encoder would write it;
//! - FNC1 in either position, the Hanzi mode and the indicators no mode
//!   has are refused as unknown modes.
//!
//! Which symbol a read found is the one drawn: a code of the drawn version,
//! read as it is (not mirrored) and dark on light. The fuzzer draws every
//! data module, so beside the symbol a false group -- three finder-like
//! patterns among its modules -- may be found, and a symbol drawn among
//! them is of a lower version than the one around it; a refusal says no
//! version, so a refusal is the drawn symbol's only where the read found
//! nothing else, or where it refuses the data (which only a symbol whose
//! codewords passed Reed-Solomon can). Where a read found nothing, the
//! fuzzer has drawn more finder-like patterns ahead of the symbol's own
//! than the 32 the reader takes (REQ-QR-7), and nothing is held. The
//! reading is held to the standard only where it corrected nothing: a
//! clean symbol whose modules were sampled amiss beyond its correction
//! may decode to another codeword, which a correct reader does with the
//! small chance the code leaves; such a symbol is held only by its damaged
//! copy reading the same or being refused as beyond its correction.
//!
//! Checksums: the Reed-Solomon code of each block's codewords, by which the
//! reader corrects them before it reads the data, and the BCH codes of the
//! format and the version information, recomputed by `protected`; the
//! damaged copy's codewords and information are then changed past them on
//! purpose, as the run asks.

use atomos_qr::{
    CharacterSet, Code, Error, ErrorCorrectionLevel, Grey, Mode, Part, Run, Segment, Symbol,
    encode, read,
};

/// The levels, by the second byte's low two bits.
const LEVELS: [ErrorCorrectionLevel; 4] = [
    ErrorCorrectionLevel::Low,
    ErrorCorrectionLevel::Medium,
    ErrorCorrectionLevel::Quartile,
    ErrorCorrectionLevel::High,
];

/// Pixels a module the symbol is drawn at upright, and its quiet zone in
/// modules.
const MODULE: usize = 2;
const QUIET_ZONE: usize = 4;

/// The luminances of a light and a dark module.
const LIGHT: u8 = 230;
const DARK: u8 = 20;

/// The second byte's bit that asks the format and the version information
/// flipped, by the five bytes after the third.
const FLIPPED: u8 = 0b0010_0000;

/// The second byte's bit that asks the symbol seen through a homography,
/// by the four bytes after the third and the flips.
const IN_PERSPECTIVE: u8 = 0b0100_0000;

/// The most a symbol seen in perspective is tilted: the homography's
/// denominator from 0.8 to 1.2 at the quiet zone's edge, each axis alike.
const MOST_TILT: f64 = 0.2;

/// The longest side of a frame a symbol is seen in, in pixels, with the
/// pixel of light ground around it: the scale is lowered below the one
/// drawn where the frame would be larger, a pixel short of it, so that the
/// extent recomputed at that scale, rounded up by a last bit, stays inside.
const MOST_SIDE: f64 = 1024.0;

/// The bits of the format information flipped in both its copies, and of
/// the version information in both of its.
#[derive(Debug, Clone, Copy, Default)]
struct Flips {
    /// Of the 15 bits of the format information, bit 0 its last.
    format: u16,
    /// Of the 18 bits of the version information, bit 0 its last.
    version: u32,
}

impl Flips {
    /// The masks of five bytes: the format's 15 bits from the first two,
    /// least significant first, the version's 18 from the other three.
    fn of([first, second, third, fourth, fifth]: [u8; 5]) -> Self {
        Self {
            format: u16::from_le_bytes([first, second]) & 0x7FFF,
            version: u32::from_le_bytes([third, fourth, fifth, 0]) & 0x3_FFFF,
        }
    }

    /// Whether the symbol of `version` still reads: at most three bits of
    /// each information flipped, as BCH(15,5) and BCH(18,6) correct, the
    /// version's not there below version 7.
    fn correctable(self, version: u8) -> bool {
        self.format.count_ones() <= 3 && (version < 7 || self.version.count_ones() <= 3)
    }

    /// The modules, row and column, flipped in a symbol of `version`, by
    /// section 7.9.1's and 7.10's places: each format bit's two, each
    /// version bit's two from version 7 on.
    fn places(self, version: u8, side: usize) -> Vec<(usize, usize)> {
        let mut places = Vec::new();
        for bit in (0..15).filter(|bit| self.format >> bit & 1 == 1) {
            places.push(match bit {
                0..=5 => (bit, 8),
                6 => (7, 8),
                7 => (8, 8),
                8 => (8, 7),
                _ => (8, 14 - bit),
            });
            places.push(if bit < 8 {
                (8, side - 1 - bit)
            } else {
                (side - 15 + bit, 8)
            });
        }
        if version >= 7 {
            for bit in (0..18).filter(|bit| self.version >> bit & 1 == 1) {
                let (near, far) = (bit / 3, side - 11 + bit % 3);
                places.push((near, far));
                places.push((far, near));
            }
        }
        places
    }
}

/// How the damaged copy is seen: turned by `angle`, at `scale` pixels a
/// module, tilted toward the viewer by `tilt` about each axis.
#[derive(Debug, Clone, Copy)]
struct View {
    /// Radians, clockwise in the image.
    angle: f64,
    /// Pixels a module where the symbol is not tilted, from 2 to 6.
    scale: f64,
    /// The homography's denominator's slope along the columns and the
    /// rows, at most [`MOST_TILT`] at the quiet zone's edge.
    tilt: (f64, f64),
}

impl View {
    /// The view of four bytes: the angle a 256th of a turn each, the
    /// scale from 2 to 6, each tilt from `-MOST_TILT` to `MOST_TILT`.
    fn of([angle, scale, across, down]: [u8; 4]) -> Self {
        let tilt = |byte: u8| (f64::from(byte) - 127.5) / 127.5 * MOST_TILT;
        Self {
            angle: f64::from(angle) * std::f64::consts::TAU / 256.0,
            scale: 2.0 + 4.0 * f64::from(scale) / 255.0,
            tilt: (tilt(across), tilt(down)),
        }
    }
}

/// The modules of a symbol as drawn: its own, those at the flipped
/// places reversed, read once each before the drawing samples them.
#[derive(Debug, Clone)]
struct Modules {
    /// Modules a side, without the quiet zone.
    side: usize,
    /// Whether each module is dark, row after row.
    dark: Vec<bool>,
}

impl Modules {
    /// The modules of `symbol`, those at `flipped` reversed.
    fn of(symbol: &Symbol, flipped: &[(usize, usize)]) -> Self {
        let side = symbol.side();
        let mut dark: Vec<bool> = (0..side * side)
            .map(|place| symbol.is_dark(place / side, place % side))
            .collect();
        for (row, column) in flipped {
            if let Some(module) = dark.get_mut(row * side + column) {
                *module = !*module;
            }
        }
        Self { side, dark }
    }

    /// Modules a side with the quiet zone.
    fn with_quiet_zone(&self) -> usize {
        self.side + 2 * QUIET_ZONE
    }

    /// Whether the module at `row` and `column` of the grid with its quiet
    /// zone is dark.
    fn dark(&self, row: usize, column: usize) -> bool {
        let (Some(row), Some(column)) =
            (row.checked_sub(QUIET_ZONE), column.checked_sub(QUIET_ZONE))
        else {
            return false;
        };
        row < self.side
            && column < self.side
            && self.dark.get(row * self.side + column) == Some(&true)
    }
}

/// The image of `modules`, upright at `MODULE` pixels a module inside its
/// quiet zone: its width, height and pixels.
fn image(modules: &Modules) -> (usize, usize, Vec<u8>) {
    let side = modules.with_quiet_zone() * MODULE;
    let pixels = (0..side * side)
        .map(|place| {
            if modules.dark(place / side / MODULE, place % side / MODULE) {
                DARK
            } else {
                LIGHT
            }
        })
        .collect();
    (side, side, pixels)
}

/// The image of `modules` seen as `view` has it on a light ground: each
/// pixel the mean of four samples, each sample's module found through the
/// homography's inverse. Its width, height and pixels.
fn seen(modules: &Modules, view: View) -> (usize, usize, Vec<u8>) {
    let half = modules.with_quiet_zone() as f64 / 2.0;
    let (sine, cosine) = view.angle.sin_cos();
    let (across, down) = view.tilt;
    // A module's place from the grid's centre, (u, v), at `x = X / W`,
    // `y = Y / W`: X = s (u cos - v sin), Y = s (u sin + v cos),
    // W = 1 + across u / half + down v / half.
    let forward = |scale: f64, (u, v): (f64, f64)| {
        let w = 1.0 + across * u / half + down * v / half;
        (
            scale * (u * cosine - v * sine) / w,
            scale * (u * sine + v * cosine) / w,
        )
    };
    let corners = [(-half, -half), (half, -half), (half, half), (-half, half)];
    let extent = |scale: f64| {
        let seen = corners.map(|corner| forward(scale, corner));
        let low = seen.iter().fold((f64::MAX, f64::MAX), |low, (x, y)| {
            (low.0.min(*x), low.1.min(*y))
        });
        let high = seen.iter().fold((f64::MIN, f64::MIN), |high, (x, y)| {
            (high.0.max(*x), high.1.max(*y))
        });
        (low, high)
    };
    let ((low_x, low_y), (high_x, high_y)) = extent(1.0);
    let scale = view
        .scale
        .min((MOST_SIDE - 3.0) / (high_x - low_x).max(high_y - low_y));
    let ((low_x, low_y), (high_x, high_y)) = extent(scale);
    let (width, height) = (
        (high_x - low_x).ceil() as usize + 2,
        (high_y - low_y).ceil() as usize + 2,
    );
    let (left, top) = (low_x - 1.0, low_y - 1.0);
    // The module under the image's point (x, y): the linear system
    // `X = x W`, `Y = y W` in u and v, solved by Cramer's rule.
    let module = |x: f64, y: f64| {
        let (a, b) = (x + left, y + top);
        let (p, q) = (
            scale * cosine - a * across / half,
            -scale * sine - a * down / half,
        );
        let (r, t) = (
            scale * sine - b * across / half,
            scale * cosine - b * down / half,
        );
        let determinant = p * t - q * r;
        if determinant.abs() < 1e-9 {
            return None;
        }
        let (u, v) = ((a * t - q * b) / determinant, (p * b - a * r) / determinant);
        let (column, row) = ((u + half).floor(), (v + half).floor());
        (column >= 0.0 && row >= 0.0).then_some((row as usize, column as usize))
    };
    let pixels = (0..width * height)
        .map(|place| {
            let (x, y) = ((place % width) as f64, (place / width) as f64);
            let darks = [(0.25, 0.25), (0.75, 0.25), (0.25, 0.75), (0.75, 0.75)]
                .into_iter()
                .filter(|(dx, dy)| {
                    module(x + dx, y + dy).is_some_and(|(row, column)| modules.dark(row, column))
                })
                .count();
            let darkening = u16::from(LIGHT - DARK) * u16::try_from(darks).unwrap_or(4) / 4;
            LIGHT - u8::try_from(darkening).unwrap_or(LIGHT - DARK)
        })
        .collect();
    (width, height, pixels)
}

/// Every code read from an image of `width` by `height` pixels.
fn read_back((width, height, pixels): (usize, usize, Vec<u8>)) -> Vec<Result<Code, Error>> {
    let Ok(frame) = Grey::new(width, height, width, &pixels) else {
        panic!("a symbol's image of {width} by {height} pixels is refused");
    };
    read(&frame)
}

/// The 45 characters of the alphanumeric mode, by their values (table 5).
const ALPHANUMERIC: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

/// The largest ECI designator: six decimal digits (section 7.4.3.2).
const MOST_DESIGNATOR: u32 = 999_999;

/// The character set ECI designator `designator` names among AIM's
/// assignments (ITS/04-023) -- `None` for one reserved, unassigned or of
/// no character set.
fn assigned(designator: u32) -> Option<CharacterSet> {
    Some(match designator {
        0 | 2 => CharacterSet::Cp437,
        1 | 3 => CharacterSet::Iso8859_1,
        4 => CharacterSet::Iso8859_2,
        5 => CharacterSet::Iso8859_3,
        6 => CharacterSet::Iso8859_4,
        7 => CharacterSet::Iso8859_5,
        8 => CharacterSet::Iso8859_6,
        9 => CharacterSet::Iso8859_7,
        10 => CharacterSet::Iso8859_8,
        11 => CharacterSet::Iso8859_9,
        12 => CharacterSet::Iso8859_10,
        13 => CharacterSet::Iso8859_11,
        15 => CharacterSet::Iso8859_13,
        16 => CharacterSet::Iso8859_14,
        17 => CharacterSet::Iso8859_15,
        18 => CharacterSet::Iso8859_16,
        20 => CharacterSet::ShiftJis,
        21 => CharacterSet::Windows1250,
        22 => CharacterSet::Windows1251,
        23 => CharacterSet::Windows1252,
        24 => CharacterSet::Windows1256,
        25 => CharacterSet::Utf16BigEndian,
        26 => CharacterSet::Utf8,
        27 | 170 => CharacterSet::Ascii,
        28 => CharacterSet::Big5,
        29 => CharacterSet::Gb18030,
        30 => CharacterSet::EucKr,
        _ => return None,
    })
}

/// What the standard reads a symbol's data codewords as.
#[derive(Debug, PartialEq, Eq)]
struct Reading {
    /// The bytes, in runs of one character set, no two neighbours alike
    /// and none empty.
    runs: Vec<Run>,
    /// The structured append header.
    part: Option<Part>,
}

impl Reading {
    /// `bytes` in `character_set` appended, to the last run where it is in
    /// the same one.
    fn append(&mut self, character_set: Option<CharacterSet>, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if let Some(last) = self.runs.last_mut()
            && last.character_set == character_set
        {
            last.bytes.extend_from_slice(bytes);
        } else {
            self.runs.push(Run {
                character_set,
                bytes: bytes.to_vec(),
            });
        }
    }

    /// Every run's bytes, end to end.
    fn bytes(&self) -> Vec<u8> {
        self.runs
            .iter()
            .flat_map(|run| run.bytes.iter().copied())
            .collect()
    }
}

/// The data codewords as a stream of bits, the most significant of the
/// first codeword first.
struct Bits<'a> {
    /// The codewords.
    codewords: &'a [u8],
    /// The bits taken.
    taken: usize,
}

impl Bits<'_> {
    /// The next `count` bits, at most 24, as a number; `None` where fewer
    /// are left.
    fn take(&mut self, count: usize) -> Option<u32> {
        let end = self.taken + count;
        if end > self.codewords.len() * 8 {
            return None;
        }
        let value = (self.taken..end).fold(0_u32, |value, place| {
            let codeword = self.codewords.get(place / 8).copied().unwrap_or(0);
            (value << 1) | u32::from((codeword >> (7 - place % 8)) & 1)
        });
        self.taken = end;
        Some(value)
    }

    /// The next `count` bits of a segment of `mode`, which ends with the
    /// data where they are not there.
    fn of(&mut self, mode: Mode, count: usize) -> Result<u32, Error> {
        self.take(count).ok_or(Error::SegmentTruncated { mode })
    }
}

/// A value the standard bounds below 256 as a byte.
fn byte(value: u32) -> u8 {
    u8::try_from(value).unwrap_or(u8::MAX)
}

/// The data codewords `codewords` of a symbol of `version` read as
/// section 7.4 writes them, with the choices the module's comment states.
fn standard(codewords: &[u8], version: u8) -> Result<Reading, Error> {
    // Table 3's three groups of versions, each with its count lengths.
    let group = match version {
        1..=9 => 0,
        10..=26 => 1,
        _ => 2,
    };
    let mut bits = Bits {
        codewords,
        taken: 0,
    };
    let mut reading = Reading {
        runs: Vec::new(),
        part: None,
    };
    let mut designated: Option<(u32, CharacterSet)> = None;
    while let Some(indicator) = bits.take(4) {
        let character_set = designated.map(|(_, character_set)| character_set);
        match indicator {
            0b0000 => break,
            0b0001 => {
                let count = bits.of(Mode::Numeric, [10, 12, 14][group])?;
                reading.append(character_set, &numeric(&mut bits, count)?);
            }
            0b0010 => {
                let count = bits.of(Mode::Alphanumeric, [9, 11, 13][group])?;
                reading.append(character_set, &alphanumeric(&mut bits, count)?);
            }
            0b0011 => {
                let mode = Mode::StructuredAppend;
                if bits.taken != 4 {
                    return Err(Error::Malformed {
                        mode,
                        value: indicator,
                    });
                }
                let index = bits.of(mode, 4)?;
                let total = bits.of(mode, 4)? + 1;
                let parity = bits.of(mode, 8)?;
                // Section 8.2: the symbol's place is one of the parts.
                if index >= total {
                    return Err(Error::Malformed { mode, value: index });
                }
                reading.part = Some(Part {
                    index: byte(index),
                    total: byte(total),
                    parity: byte(parity),
                });
            }
            0b0100 => {
                let count = bits.of(Mode::Byte, [8, 16, 16][group])?;
                let bytes = (0..count)
                    .map(|_| bits.of(Mode::Byte, 8).map(byte))
                    .collect::<Result<Vec<u8>, Error>>()?;
                reading.append(character_set, &bytes);
            }
            0b0111 => {
                let designator = designator(&mut bits)?;
                let Some(named) = assigned(designator) else {
                    return Err(Error::UnknownCharacterSet { designator });
                };
                match designated {
                    None => designated = Some((designator, named)),
                    Some((first, before)) if before != named => {
                        return Err(Error::SecondCharacterSet {
                            first,
                            second: designator,
                        });
                    }
                    Some(_) => {}
                }
            }
            0b1000 => {
                let count = bits.of(Mode::Kanji, [8, 10, 12][group])?;
                let bytes = kanji(&mut bits, count)?;
                reading.append(Some(CharacterSet::ShiftJis), &bytes);
            }
            other => {
                return Err(Error::UnknownMode {
                    indicator: byte(other),
                });
            }
        }
    }
    Ok(reading)
}

/// `count` digits, as ASCII: three in ten bits, the last two in seven or
/// one in four, each group below a thousand, a hundred or ten (section
/// 7.4.4).
fn numeric(bits: &mut Bits<'_>, count: u32) -> Result<Vec<u8>, Error> {
    let mode = Mode::Numeric;
    let mut digits = Vec::new();
    let mut left = count;
    while left > 0 {
        let (width, length, bound) = match left {
            1 => (1, 4, 10),
            2 => (2, 7, 100),
            _ => (3, 10, 1000),
        };
        let value = bits.of(mode, length)?;
        if value >= bound {
            return Err(Error::Malformed { mode, value });
        }
        digits.extend(format!("{value:0width$}").bytes());
        left = left.saturating_sub(u32::try_from(width).unwrap_or(u32::MAX));
    }
    Ok(digits)
}

/// `count` characters of the alphanumeric set, as ASCII: two in eleven
/// bits as 45 times the first and the second, the last one alone in six
/// (section 7.4.5).
fn alphanumeric(bits: &mut Bits<'_>, count: u32) -> Result<Vec<u8>, Error> {
    let mode = Mode::Alphanumeric;
    let character = |value: u32| {
        ALPHANUMERIC
            .get(usize::try_from(value).unwrap_or(usize::MAX))
            .copied()
            .ok_or(Error::Malformed { mode, value })
    };
    let mut characters = Vec::new();
    let mut left = count;
    while left > 0 {
        if left == 1 {
            characters.push(character(bits.of(mode, 6)?)?);
            left = 0;
        } else {
            let value = bits.of(mode, 11)?;
            if value >= 45 * 45 {
                return Err(Error::Malformed { mode, value });
            }
            characters.push(character(value / 45)?);
            characters.push(character(value % 45)?);
            left -= 2;
        }
    }
    Ok(characters)
}

/// `count` kanji of thirteen bits, as their two bytes of Shift JIS: section
/// 7.4.6's compaction undone.
fn kanji(bits: &mut Bits<'_>, count: u32) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    for _ in 0..count {
        let value = bits.of(Mode::Kanji, 13)?;
        let compacted = ((value / 0xC0) << 8) | (value % 0xC0);
        let shift_jis = if compacted <= 0x9FFC - 0x8140 {
            compacted + 0x8140
        } else {
            compacted + 0xC140
        };
        bytes.extend([byte(shift_jis >> 8), byte(shift_jis & 0xFF)]);
    }
    Ok(bytes)
}

/// An ECI designator (section 7.4.3.2, table 4): in one, two or three
/// bytes as the first's high bits say, `0`, `10` or `110`, the value the
/// bits after them, no larger than 999 999 and too large for the shorter
/// forms.
fn designator(bits: &mut Bits<'_>) -> Result<u32, Error> {
    let mode = Mode::Eci;
    let first = bits.of(mode, 8)?;
    let (designator, least) = if first & 0b1000_0000 == 0 {
        (first, 0)
    } else if first & 0b1100_0000 == 0b1000_0000 {
        (((first & 0b0011_1111) << 8) | bits.of(mode, 8)?, 1 << 7)
    } else if first & 0b1110_0000 == 0b1100_0000 {
        (((first & 0b0001_1111) << 16) | bits.of(mode, 16)?, 1 << 14)
    } else {
        return Err(Error::Malformed { mode, value: first });
    };
    if designator < least || designator > MOST_DESIGNATOR {
        return Err(Error::Malformed {
            mode,
            value: designator,
        });
    }
    Ok(designator)
}

/// Whether `code` is the symbol drawn at `version`: of that version, read
/// as it is and dark on light.
fn is_drawn(code: &Code, version: u8) -> bool {
    code.version == version && !code.mirrored && !code.inverted
}

/// The code of the symbol drawn at `version` among `codes`.
fn drawn(codes: &[Result<Code, Error>], version: u8) -> Option<&Code> {
    codes.iter().flatten().find(|code| is_drawn(code, version))
}

/// Whether `error` refuses a symbol's data, which only a symbol whose
/// codewords passed Reed-Solomon reaches.
fn refuses_data(error: &Error) -> bool {
    matches!(
        error,
        Error::UnknownMode { .. }
            | Error::SegmentTruncated { .. }
            | Error::Malformed { .. }
            | Error::UnknownCharacterSet { .. }
            | Error::SecondCharacterSet { .. }
    )
}

/// The read of the clean symbol held to the standard's reading of its
/// data codewords, `expected`: a code of the symbol drawn that corrected
/// nothing has its level, mask, runs and part; a refusal of data is the
/// standard's refusal.
fn hold_to_the_standard(
    codes: &[Result<Code, Error>],
    (version, level, mask): (u8, ErrorCorrectionLevel, u8),
    expected: &Result<Reading, Error>,
) {
    for code in codes {
        match (code, expected) {
            (Ok(code), Ok(reading)) if is_drawn(code, version) && code.corrected_codewords == 0 => {
                assert_eq!((code.level, code.mask), (level, mask));
                assert_eq!(
                    code.payload.bytes(),
                    reading.bytes(),
                    "version {version}: the bytes"
                );
                assert_eq!(
                    code.payload.runs(),
                    reading.runs.as_slice(),
                    "version {version}: the runs"
                );
                assert_eq!(code.part, reading.part, "version {version}: the part");
            }
            (Ok(code), Err(error)) if is_drawn(code, version) && code.corrected_codewords == 0 => {
                panic!(
                    "version {version}: read as {code:?}, which the standard refuses: {error:?}"
                );
            }
            (Err(error), Ok(reading)) if refuses_data(error) => {
                panic!(
                    "version {version}: refused as {error:?}, which the standard reads: {reading:?}"
                );
            }
            (Err(error), Err(refusal)) if refuses_data(error) => {
                assert_eq!(error, refusal, "version {version}: the refusal");
            }
            _ => {}
        }
    }
}

/// What a run did to the copy of the symbol it reads a second time.
#[derive(Debug, Clone, Copy)]
struct Damage {
    /// The codewords in error.
    codewords: usize,
    /// Whether the damage is within what the symbol corrects: its
    /// codewords at most its blocks' capacity, at most three bits of its
    /// format and of its version information flipped, drawn upright.
    correctable: bool,
}

/// The read of the damaged copy held to the clean one's, the symbol drawn
/// at `version`, `level` and `mask`: at the drawn format, the same payload
/// and part, at least the codewords damaged said corrected, or a refusal;
/// within what the symbol corrects, the drawn format and nothing less
/// than the clean read.
fn hold_the_damaged_copy(
    clean: &[Result<Code, Error>],
    damaged: &[Result<Code, Error>],
    (version, level, mask): (u8, ErrorCorrectionLevel, u8),
    damage: Damage,
) {
    let at_the_drawn_format =
        |code: &&Code| is_drawn(code, version) && (code.level, code.mask) == (level, mask);
    if damage.correctable {
        for code in damaged
            .iter()
            .flatten()
            .filter(|code| is_drawn(code, version))
        {
            assert_eq!(
                (code.level, code.mask),
                (level, mask),
                "a format within its correction reads as drawn: {code:?}"
            );
        }
    }
    if let Some(clean_code) = drawn(clean, version) {
        let mut read = damaged
            .iter()
            .flatten()
            .filter(at_the_drawn_format)
            .peekable();
        if read.peek().is_some() {
            for code in read {
                assert_eq!(clean_code.payload, code.payload, "the same payload");
                assert_eq!(clean_code.part, code.part, "the same part");
                // At least the codewords damaged: the damaged image's
                // other modules may move which region of a module's size
                // the alignment search takes first, and a grid so set may
                // sample a module more amiss.
                if clean_code.corrected_codewords == 0 {
                    assert!(
                        code.corrected_codewords >= damage.codewords,
                        "{} codewords corrected of {} damaged",
                        code.corrected_codewords,
                        damage.codewords
                    );
                }
            }
            return;
        }
        // Past its correction, or sampled amiss already, the symbol may be
        // refused once damaged; beside a false group, what a read found
        // other than the symbol is no evidence of it.
        if !damage.correctable
            || clean_code.corrected_codewords > 0
            || clean.len() != 1
            || damaged.len() != 1
        {
            return;
        }
        panic!(
            "read clean as {clean_code:?}, damaged in {} codewords as {damaged:?}",
            damage.codewords
        );
    }
    let [Err(refusal)] = clean else {
        return;
    };
    if !refuses_data(refusal) {
        return;
    }
    if let Some(code) = damaged.iter().flatten().find(at_the_drawn_format) {
        panic!("refused clean as {refusal:?}, read damaged as {code:?}");
    }
    if damage.correctable
        && let [Err(damaged_refusal)] = damaged
    {
        assert!(
            damaged_refusal == refusal || *damaged_refusal == Error::Uncorrectable,
            "the same refusal: {refusal:?}, {damaged_refusal:?}"
        );
    }
}

/// The bytes `N` at the front of `bytes` where `asked`, and the rest; `None`
/// where `bytes` is shorter.
fn taken<const N: usize>(bytes: &[u8], asked: bool) -> Option<(Option<[u8; N]>, &[u8])> {
    if !asked {
        return Some((None, bytes));
    }
    let (front, rest) = bytes.split_first_chunk::<N>()?;
    Some((Some(*front), rest))
}

/// One run.
fn exercise(input: &[u8]) {
    let [first, second, corrupt, rest @ ..] = input else {
        return;
    };
    let level = LEVELS[usize::from(second & 0b11)];
    let mask = (second >> 2) & 0b111;
    if first & 0x80 != 0 {
        let data = rest;
        let Ok(symbol) = encode(&[Segment::bytes(data)], level, None) else {
            return;
        };
        let codes = read_back(image(&Modules::of(&symbol, &[])));
        // As below: more finder-like patterns than the reader takes.
        if codes.is_empty() {
            return;
        }
        let read = codes.iter().flatten().any(|code| {
            is_drawn(code, symbol.version())
                && code.payload.bytes() == data
                && code.part.is_none()
                && (code.level, code.mask) == (level, symbol.mask())
        });
        assert!(
            read,
            "the symbol of {} bytes, version {} at {level}, reads: {codes:?}",
            data.len(),
            symbol.version()
        );
        return;
    }
    let Some((flips, rest)) = taken::<5>(rest, second & FLIPPED != 0) else {
        return;
    };
    let Some((view, data)) = taken::<4>(rest, second & IN_PERSPECTIVE != 0) else {
        return;
    };
    let (flips, view) = (flips.map(Flips::of).unwrap_or_default(), view.map(View::of));
    let version = (first & 0x3F) % 40 + 1;
    let (Some(count), Some(capacity)) = (
        atomos_qr::data_codewords(version, level),
        atomos_qr::correction_capacity(version, level),
    ) else {
        panic!("version {version} has no data codewords at {level}");
    };
    let codewords: Vec<u8> = data
        .iter()
        .copied()
        .chain([0xEC, 0x11].into_iter().cycle())
        .take(count)
        .collect();
    let (all, clean) = protected(version, level, mask, &codewords);
    let read_clean = read_back(image(&Modules::of(&clean, &[])));
    hold_to_the_standard(
        &read_clean,
        (version, level, mask),
        &standard(&codewords, version),
    );
    // Corrupt up to twice the capacity: places and values from the input's
    // end.
    let errors = usize::from(*corrupt) % (2 * capacity + 1);
    let mut corrupted = all.clone();
    for index in 0..errors {
        let draw = data
            .get(data.len().saturating_sub(1 + index))
            .copied()
            .unwrap_or(0);
        let place = (usize::from(draw) * 131 + index * 977) % corrupted.len();
        corrupted[place] ^= draw | 1;
    }
    // A place drawn twice may be put back: the codewords in error are
    // those that differ at the end.
    let damaged = corrupted
        .iter()
        .zip(&all)
        .filter(|(left, right)| left != right)
        .count();
    let Ok(damaged_symbol) = atomos_qr::placed(version, level, mask, &corrupted) else {
        panic!("the corrupted codewords are not placed");
    };
    let modules = Modules::of(
        &damaged_symbol,
        &flips.places(version, damaged_symbol.side()),
    );
    let damaged_image = match view {
        Some(view) => seen(&modules, view),
        None => image(&modules),
    };
    hold_the_damaged_copy(
        &read_clean,
        &read_back(damaged_image),
        (version, level, mask),
        Damage {
            codewords: damaged,
            correctable: damaged <= capacity && flips.correctable(version) && view.is_none(),
        },
    );
}

/// The symbol of the data codewords `codewords`, and the codewords with
/// their code, every layer the reader checks recomputed by atomos-qr's own
/// encoder -- each block's Reed-Solomon code, and the format and the
/// version information with their BCH codes -- so that the run's damage,
/// never the layer, decides what the reader is handed.
fn protected(
    version: u8,
    level: ErrorCorrectionLevel,
    mask: u8,
    codewords: &[u8],
) -> (Vec<u8>, Symbol) {
    let Ok(all) = atomos_qr::codewords(version, level, codewords) else {
        panic!(
            "{} data codewords of version {version} at {level} are refused",
            codewords.len()
        );
    };
    let Ok(clean) = atomos_qr::placed(version, level, mask, &all) else {
        panic!("the codewords of version {version} at {level} are not placed");
    };
    (all, clean)
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
