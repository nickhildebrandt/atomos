// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-QR-1, REQ-QR-3, REQ-QR-5, REQ-QR-6, REQ-QR-7, REQ-QR-9. Technique: fuzz, property. Oracle: relation, specification.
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
//!   With up to the capacity of its blocks' codewords corrupted -- in all,
//!   so that no block holds more -- it reads the same, and says the
//!   codewords it corrected.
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
//! format and the version information, recomputed by `protected`.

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

/// Pixels a module the symbol is drawn at, and its quiet zone in modules.
const MODULE: usize = 2;
const QUIET_ZONE: usize = 4;

/// The image of `symbol`, upright, `MODULE` pixels a module, inside its
/// quiet zone: its side and its pixels.
fn image(symbol: &Symbol) -> (usize, Vec<u8>) {
    let modules = symbol.side() + 2 * QUIET_ZONE;
    let side = modules * MODULE;
    let mut pixels = vec![230_u8; side * side];
    for (place, pixel) in pixels.iter_mut().enumerate() {
        let (row, column) = (place / side / MODULE, place % side / MODULE);
        let inside = (QUIET_ZONE..QUIET_ZONE + symbol.side()).contains(&row)
            && (QUIET_ZONE..QUIET_ZONE + symbol.side()).contains(&column);
        if inside && symbol.is_dark(row - QUIET_ZONE, column - QUIET_ZONE) {
            *pixel = 20;
        }
    }
    (side, pixels)
}

/// Every code read from `symbol`'s image.
fn read_back(symbol: &Symbol) -> Vec<Result<Code, Error>> {
    let (side, pixels) = image(symbol);
    let Ok(frame) = Grey::new(side, side, side, &pixels) else {
        panic!("a symbol's image of {side} pixels a side is refused");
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

/// The read of the corrupted symbol held to the clean one's, `damaged`
/// its codewords in error: the same payload and part, at least the
/// codewords damaged said corrected, or the same refusal.
fn hold_the_damaged_copy(
    clean: &[Result<Code, Error>],
    corrupted: &[Result<Code, Error>],
    version: u8,
    damaged: usize,
) {
    if let Some(clean_code) = drawn(clean, version) {
        if let Some(code) = drawn(corrupted, version) {
            assert_eq!(clean_code.payload, code.payload, "the same payload");
            assert_eq!(clean_code.part, code.part, "the same part");
            // At least the codewords damaged: the corrupted image's other
            // modules may move which region of a module's size the
            // alignment search takes first, and a grid so set may sample
            // a module more amiss.
            if clean_code.corrected_codewords == 0 {
                assert!(
                    code.corrected_codewords >= damaged,
                    "{} codewords corrected of {damaged} damaged",
                    code.corrected_codewords
                );
            }
            return;
        }
        // Sampled amiss already, the symbol may be beyond its correction
        // once corrupted; beside a false group, what a read found other
        // than the symbol is no evidence of it.
        if clean_code.corrected_codewords > 0 || clean.len() != 1 || corrupted.len() != 1 {
            return;
        }
        panic!("read clean as {clean_code:?}, corrupted in {damaged} codewords as {corrupted:?}");
    }
    let [Err(refusal)] = clean else {
        return;
    };
    if !refuses_data(refusal) {
        return;
    }
    if let Some(code) = drawn(corrupted, version) {
        panic!("refused clean as {refusal:?}, read corrupted as {code:?}");
    }
    if let [Err(corrupted_refusal)] = corrupted {
        assert!(
            corrupted_refusal == refusal || *corrupted_refusal == Error::Uncorrectable,
            "the same refusal: {refusal:?}, {corrupted_refusal:?}"
        );
    }
}

/// One run.
fn exercise(input: &[u8]) {
    let [first, second, corrupt, data @ ..] = input else {
        return;
    };
    let level = LEVELS[usize::from(second & 0b11)];
    let mask = (second >> 2) & 0b111;
    if first & 0x80 != 0 {
        let Ok(symbol) = encode(&[Segment::bytes(data)], level, None) else {
            return;
        };
        let codes = read_back(&symbol);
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
    let read_clean = read_back(&clean);
    hold_to_the_standard(
        &read_clean,
        (version, level, mask),
        &standard(&codewords, version),
    );
    // Corrupt up to the capacity: places and values from the input's end.
    let errors = usize::from(*corrupt) % (capacity + 1);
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
    hold_the_damaged_copy(&read_clean, &read_back(&damaged_symbol), version, damaged);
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
