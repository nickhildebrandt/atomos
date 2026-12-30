// SPDX-License-Identifier: MIT OR Apache-2.0

//! The columns against glibc's, over every Unicode scalar value: each
//! character glibc's UTF-8 character map lists, measured by this crate and
//! by glibc's own width table, every difference one of those named below
//! with its cause; and each it does not list, for which `wcwidth(3)`
//! answers -1, counted under its one named cause.
//!
//! glibc's `wcwidth(3)` in a UTF-8 locale -- `C.UTF-8` among them --
//! answers from the locale's width table, which `localedef` compiles from
//! the WIDTH section of the UTF-8 character map, a character the map lists
//! and that section does not taking one column, and one it does not list
//! answered -1. The test reads that map where Debian's `locales` package
//! installs it, rather than calling `wcwidth` itself: the C library is
//! reached only through the five modules §3 grants `unsafe`, and the map is
//! the very table the call answers from.

use std::collections::BTreeMap;

use atomos_archive_decoder::{Bounds, PRESET_MEMORY, decode};
use atomos_archive_methods::Gzip;

/// Where glibc's UTF-8 character map is.
const CHARACTER_MAP: &str = "/usr/share/i18n/charmaps/UTF-8.gz";

/// A code point as the character map writes it: `<U0041>`.
fn code_point(text: &str) -> u32 {
    let digits = text
        .strip_prefix("<U")
        .and_then(|text| text.strip_suffix('>'))
        .unwrap_or_else(|| panic!("a code point: {text:?}"));
    u32::from_str_radix(digits, 16).unwrap_or_else(|_| panic!("hexadecimal: {text:?}"))
}

/// glibc's columns of every character its map lists: what the WIDTH
/// section says, and one for the rest.
fn glibc() -> BTreeMap<u32, usize> {
    assert!(
        std::path::Path::new(CHARACTER_MAP).is_file(),
        "{CHARACTER_MAP} is there: Debian's locales package installs it (ci/tools.tsv)"
    );
    let compressed = std::fs::read(CHARACTER_MAP).expect("the map read");
    let bounds = Bounds {
        expanded_bytes: u64::MAX,
        memory_bytes: PRESET_MEMORY,
    };
    let text = decode(Gzip::default(), &compressed, bounds)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .expect("the map is gzip of UTF-8");
    let section = |name: &str| {
        let start = text
            .find(&format!("\n{name}\n"))
            .unwrap_or_else(|| panic!("a {name} section"));
        let end = text[start..]
            .find(&format!("\nEND {name}\n"))
            .unwrap_or_else(|| panic!("the end of the {name} section"));
        text[start + name.len() + 2..start + end]
            .lines()
            .filter(|line| !line.starts_with('%') && !line.is_empty())
            .collect::<Vec<&str>>()
    };
    let mut columns = BTreeMap::new();
    for line in section("CHARMAP") {
        let names = line.split_whitespace().next().unwrap_or_default();
        let (first, last) = names.split_once("..").unwrap_or((names, names));
        for code in code_point(first)..=code_point(last) {
            columns.insert(code, 1);
        }
    }
    for line in section("WIDTH") {
        let (names, wide) = line
            .split_once('\t')
            .unwrap_or_else(|| panic!("a range and its width: {line:?}"));
        let (first, last) = names.split_once("...").unwrap_or((names, names));
        let wide: usize = wide.trim().parse().expect("a width");
        for code in code_point(first)..=code_point(last) {
            columns.insert(code, wide);
        }
    }
    columns
}

/// The General Category of every code point by this crate's
/// `DerivedGeneralCategory.txt`: `Cn`, unassigned, where it names none.
fn categories() -> BTreeMap<u32, String> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/data/character-database/DerivedGeneralCategory.txt"
    );
    let text = std::fs::read_to_string(path).expect("the categories");
    let mut categories = BTreeMap::new();
    for line in text.lines() {
        let data = line.split('#').next().unwrap_or_default().trim();
        let Some((range, category)) = data.split_once(';') else {
            continue;
        };
        let range = range.trim();
        let (first, last) = range.split_once("..").unwrap_or((range, range));
        let hexadecimal = |text: &str| u32::from_str_radix(text, 16).expect("a code point");
        for code in hexadecimal(first)..=hexadecimal(last) {
            categories.insert(code, category.trim().to_owned());
        }
    }
    categories
}

/// What the comparison over every scalar value found.
#[derive(Debug, PartialEq, Eq, Default)]
struct Compared {
    /// Every difference over the characters glibc's map lists but the
    /// controls, for which `wcwidth` answers -1, as runs of consecutive
    /// code points of the same pair of widths: the first, the last, ours
    /// and glibc's.
    differences: Vec<(u32, u32, usize, usize)>,
    /// The characters glibc's map lists, the controls among them.
    listed: usize,
    /// The controls glibc's map lists: `wcwidth` -1, this crate none, and
    /// the display shows each escaped.
    controls: usize,
    /// The code points its map does not list that Unicode 18.0.0 leaves
    /// unassigned or makes noncharacters: `wcwidth` -1.
    unassigned: usize,
    /// The code points its map does not list that Unicode 18.0.0 assigns:
    /// characters assigned after Unicode 16.0.0, glibc 2.41's version,
    /// `wcwidth` -1, measured here by this crate's table alone.
    newer: usize,
}

/// Every scalar value compared.
fn compared() -> Compared {
    let glibc = glibc();
    let categories = categories();
    let mut compared = Compared::default();
    for character in (0..=0x10_ffff).filter_map(char::from_u32) {
        let code = u32::from(character);
        let category = categories.get(&code).map_or("Cn", String::as_str);
        let Some(&theirs) = glibc.get(&code) else {
            if category == "Cn" {
                compared.unassigned += 1;
            } else {
                compared.newer += 1;
            }
            continue;
        };
        compared.listed += 1;
        if category == "Cc" {
            assert_eq!(atomos_terminal_text::columns(character), 0, "{code:x}");
            compared.controls += 1;
            continue;
        }
        let ours = atomos_terminal_text::columns(character);
        if ours == theirs {
            continue;
        }
        match compared.differences.last_mut() {
            Some((_, last, held_ours, held_theirs))
                if *last + 1 == code && (*held_ours, *held_theirs) == (ours, theirs) =>
            {
                *last = code;
            }
            _ => compared.differences.push((code, code, ours, theirs)),
        }
    }
    compared
}

/// Every difference from glibc 2.41's table (Unicode 16.0.0), with its
/// cause: the first, the last, this crate's columns, glibc's, and why. No
/// character glibc assigns changed its properties from Unicode 16.0.0 to
/// 18.0.0 in a way that moves its columns; the characters 17.0.0 and
/// 18.0.0 assign first are not in glibc's map, and are counted apart.
const EXPLAINED: [(u32, u32, usize, usize, &str); 4] = [
    (
        0x3164,
        0x3164,
        2,
        0,
        "HANGUL FILLER, a default ignorable letter East Asian Width calls wide: glibc measures \
         every default ignorable character none, this crate only a format character, so that a \
         terminal that draws the filler -- VTE, by GLib's g_unichar_iszerowidth -- is never \
         measured narrower",
    ),
    (
        0x3248,
        0x324f,
        1,
        2,
        "the circled numbers ten to eighty on a black square, East Asian Width ambiguous: \
         glibc's own choice measures them wide; this crate measures every ambiguous character \
         narrow, as a terminal outside East Asia draws it",
    ),
    (
        0xffa0,
        0xffa0,
        1,
        0,
        "HALFWIDTH HANGUL FILLER, a default ignorable letter: as HANGUL FILLER, at one column",
    ),
    (
        0x1_f1e6,
        0x1_f1ff,
        2,
        1,
        "the regional indicators, East Asian Width narrow but of emoji presentation \
         (Emoji_Presentation), which this crate measures two",
    ),
];

/// Verifies: REQ-OUT-3. Technique: differential, exhaustive (every
/// Unicode scalar value). Oracle: reference (glibc's own width table, from
/// which `wcwidth(3)` answers in `C.UTF-8`).
#[test]
fn every_character_takes_glibc_s_columns_but_where_a_named_cause_differs() {
    let compared = compared();
    let explained: Vec<(u32, u32, usize, usize)> = EXPLAINED
        .iter()
        .map(|&(first, last, ours, theirs, _)| (first, last, ours, theirs))
        .collect();
    assert_eq!(
        compared,
        Compared {
            differences: explained,
            listed: 292_531,
            controls: 65,
            unassigned: 801_723,
            newer: 17_810,
        },
        "every difference named with its cause, and every code point glibc does not list \
         counted under its own"
    );
    assert_eq!(
        compared.listed + compared.unassigned + compared.newer,
        0x11_0000 - 0x800,
        "every scalar value, the surrogates aside, compared or counted"
    );
}
