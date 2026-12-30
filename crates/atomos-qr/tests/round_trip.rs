// SPDX-License-Identifier: Apache-2.0

//! QR codes written by the crate's encoder and read back by its reader,
//! and compared with what qrencode writes. The requirement: a symbol
//! written of any payload in any mode, at any level, with any mask, reads
//! back as that payload with what it was written with; and where qrencode
//! wrote the same segments at the same version, level and mask, the two
//! symbols are the same module for module.

mod common;

use atomos_qr::{
    CharacterSet, Code, ErrorCorrectionLevel, Grey, Part, Segment, data_codewords, encode, read,
};
use atomos_syscall_process::random::Seeded;
use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};
use proptest::{option, sample};

use common::{Symbol, upright};

/// The levels.
const LEVELS: [ErrorCorrectionLevel; 4] = [
    ErrorCorrectionLevel::Low,
    ErrorCorrectionLevel::Medium,
    ErrorCorrectionLevel::Quartile,
    ErrorCorrectionLevel::High,
];

/// The 45 characters of the alphanumeric mode (ISO/IEC 18004:2015 table
/// 5).
const ALPHANUMERIC: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

/// The one code read from an upright image of `symbol`, three pixels a
/// module.
fn read_back(symbol: &Symbol) -> Result<Code, String> {
    let (size, pixels) = upright(symbol, 3);
    let image =
        Grey::new(size, size, size, &pixels).map_err(|refused| atomos_error::said(&refused))?;
    let mut codes = read(&image);
    if codes.len() != 1 {
        return Err(format!("{} symbols found", codes.len()));
    }
    codes.remove(0).map_err(|error| atomos_error::said(&error))
}

/// A mode the encoder writes characters in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Digits.
    Numeric,
    /// The 45 characters.
    Alphanumeric,
    /// Any byte.
    Byte,
}

impl Mode {
    /// The bits of `count` characters (sections 7.4.4 to 7.4.6).
    fn bits(self, count: usize) -> usize {
        match self {
            Self::Numeric => count / 3 * 10 + [0, 4, 7][count % 3],
            Self::Alphanumeric => count / 2 * 11 + count % 2 * 6,
            Self::Byte => count * 8,
        }
    }

    /// The length of its character count in a symbol of `version` (table
    /// 3).
    fn count_length(self, version: u8) -> usize {
        let class = match version {
            1..=9 => 0,
            10..=26 => 1,
            _ => 2,
        };
        match self {
            Self::Numeric => [10, 12, 14][class],
            Self::Alphanumeric => [9, 11, 13][class],
            Self::Byte => [8, 16, 16][class],
        }
    }

    /// The segment of `payload` in the mode.
    fn segment(self, payload: &[u8]) -> Segment {
        match self {
            Self::Numeric => Segment::numeric(payload).expect("digits"),
            Self::Alphanumeric => Segment::alphanumeric(payload).expect("the 45 characters"),
            Self::Byte => Segment::bytes(payload),
        }
    }

    /// A character of the mode drawn from `stream`, each as likely as any
    /// other.
    fn character(self, stream: &mut Seeded) -> u8 {
        let set: &[u8] = match self {
            Self::Numeric => b"0123456789",
            Self::Alphanumeric => ALPHANUMERIC,
            Self::Byte => return stream.draw().to_be_bytes()[0],
        };
        let most = u64::try_from(set.len() - 1).unwrap_or(0);
        set[usize::try_from(stream.up_to(most)).unwrap_or(0)]
    }
}

/// The most characters of `mode` a symbol of `version` at `level` holds
/// after `header` bits of other segments, by the standard's arithmetic;
/// `None` where not even none fit.
fn most(mode: Mode, version: u8, level: ErrorCorrectionLevel, header: usize) -> Option<usize> {
    let data = data_codewords(version, level)? * 8;
    let room = data.checked_sub(header + 4 + mode.count_length(version))?;
    (0..=room)
        .take_while(|count| mode.bits(*count) <= room)
        .last()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-QR-9. Technique: property. Oracle: relation.
    #[test]
    fn every_payload_written_reads_back_with_its_version_level_and_mask(
        mode in sample::select(vec![Mode::Numeric, Mode::Alphanumeric, Mode::Byte]),
        level in sample::select(LEVELS.to_vec()),
        mask in option::of(0..8_u8),
        version in 1..=40_u8,
        length in any::<sample::Index>(),
        seed in any::<u64>(),
        eci in option::of(sample::select(vec![CharacterSet::Utf8, CharacterSet::Iso8859_1, CharacterSet::ShiftJis])),
        part in option::of((0..16_u8, 1..=16_u8, any::<u8>())),
    ) {
        let part = part.map(|(index, total, parity)| Part { index: index % total, total, parity });
        let header = part.map_or(0, |_| 20) + eci.map_or(0, |_| 12);
        // A payload the version holds and the one before it does not, so
        // that the version written is the least that holds it.
        let Some(largest) = most(mode, version, level, header) else {
            return Ok(());
        };
        let least = most(mode, version - 1, level, header).map_or(0, |count| count + 1);
        let count = if least > largest { largest } else { least + length.index(largest - least + 1) };
        let mut stream = Seeded::new(seed);
        let payload: Vec<u8> = (0..count).map(|_| mode.character(&mut stream)).collect();
        let mut segments = Vec::new();
        if let Some(part) = part {
            segments.push(Segment::part(part).expect("a part"));
        }
        if let Some(character_set) = eci {
            segments.push(Segment::eci(character_set));
        }
        segments.push(mode.segment(&payload));
        let written = encode(&segments, level, mask).expect("the version holds it");
        if least <= largest {
            prop_assert_eq!(written.version(), version, "the least version that holds it");
        }
        prop_assert!(mask.is_none_or(|mask| mask == written.mask()));
        let code = read_back(&Symbol::of(&written)).map_err(proptest::test_runner::TestCaseError::fail)?;
        prop_assert_eq!(code.payload.bytes(), payload);
        prop_assert_eq!(
            (code.version, code.level, code.mask, code.part),
            (written.version(), level, written.mask(), part)
        );
        prop_assert!(code.payload.runs().iter().all(|run| run.character_set == eci));
        prop_assert_eq!((code.mirrored, code.inverted, code.corrected_codewords), (false, false, 0));
    }
}

/// Verifies: REQ-QR-9. Technique: differential. Oracle: reference.
#[test]
fn a_symbol_written_is_qrencode_s_where_both_choose_alike() {
    // The fixtures of tests/fixtures/symbols whose segments are one mode
    // and whose version is the least that holds them -- qrencode wrote the
    // others at a version asked for, or in several modes of its choosing.
    // The mask is the one qrencode chose, read from its symbol: left to
    // choose, the two score the section 7.8.3 penalty differently
    // (version-01-low-byte: qrencode 0, this crate 6), so the choice is
    // held to the rules by the unit tests of `encode::penalty`.
    let cases: [(&str, &[u8], ErrorCorrectionLevel); 4] = [
        ("version-01-low-byte", b"atomos", ErrorCorrectionLevel::Low),
        (
            "version-01-medium-numeric",
            b"01234567",
            ErrorCorrectionLevel::Medium,
        ),
        (
            "version-02-quartile-alphanumeric",
            b"HELLO WORLD $%*+-./:",
            ErrorCorrectionLevel::Quartile,
        ),
        (
            "version-25-medium-byte",
            &b"The Camera reads QR codes from its viewfinder. ".repeat(20),
            ErrorCorrectionLevel::Medium,
        ),
    ];
    for (name, payload, level) in cases {
        let reference = Symbol::fixture(name);
        let theirs = read_back(&reference).unwrap_or_else(|why| panic!("{name}: {why}"));
        let written = encode(&[Segment::fitting(payload)], level, Some(theirs.mask))
            .unwrap_or_else(|refused| panic!("{name}: {}", atomos_error::said(&refused)));
        assert_eq!(written.version(), theirs.version, "{name}");
        let ours = Symbol::of(&written);
        let differing: Vec<(usize, usize)> = (0..ours.side)
            .flat_map(|row| (0..ours.side).map(move |column| (row, column)))
            .filter(|(row, column)| ours.rows[*row][*column] != reference.rows[*row][*column])
            .collect();
        assert_eq!(differing, [], "{name}: the modules that differ");
    }
}
