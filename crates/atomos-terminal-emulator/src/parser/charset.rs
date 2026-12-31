// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/parser-charset.hh, src/parser-charset-tables.hh and
// parser.cc's parse_host_escape and parse_charset_*), by David Herrmann and
// Christian Persch, under the LGPL-3.0-or-later, conveyed under the
// GPL-3.0-or-later as section 2 of the LGPL lets; the notice is in this
// crate's ATTRIBUTION.md; changed for atomos as
// docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/parser-charset-tables.hh`, `src/parser-charset.hh`,
//! `src/parser.cc`; translated into Rust.
//!
//! The character sets the escape sequences designate (ECMA-35), and which
//! sequence designates which: the sets ISO 2375 registers, DEC's own, its
//! national replacement sets, and the other coding systems.
//!
//! A designation is ESC with intermediates and a final: `(`, `)`, `*`, `+`
//! designate a set of 94 characters into G0 to G3, `-`, `.`, `/` a set of
//! 96 into G1 to G3, `$` before them a multibyte set, `!` and `"` a set of
//! C0 or C1 controls, `%` another coding system. A further intermediate
//! chooses among the sets of one final; space designates a dynamically
//! redefinable set (DRCS), and the final 7/14 the empty set (ECMA-35
//! section 14.1).

use super::{Command, first_intermediate, later_intermediates};

/// A character set (VTE's `VTE_CHARSET_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Charset {
    /// No character set.
    None,
    /// A dynamically redefinable set (ECMA-35 section 14.4).
    Drcs,
    /// The empty set (ECMA-35 section 14.1).
    Empty,
    /// The return to ISO 2022 from another coding system.
    Return,
    /// The set ISO-IR 1 registers.
    Ir1,
    /// The set ISO-IR 2 registers.
    Ir2,
    /// The set ISO-IR 4 registers.
    Ir4,
    /// The set ISO-IR 6 registers.
    Ir6,
    /// The set ISO-IR 7 registers.
    Ir7,
    /// The set ISO-IR 8-1 registers.
    Ir8_1,
    /// The set ISO-IR 8-2 registers.
    Ir8_2,
    /// The set ISO-IR 9-1 registers.
    Ir9_1,
    /// The set ISO-IR 9-2 registers.
    Ir9_2,
    /// The set ISO-IR 10 registers.
    Ir10,
    /// The set ISO-IR 11 registers.
    Ir11,
    /// The set ISO-IR 13 registers.
    Ir13,
    /// The set ISO-IR 14 registers.
    Ir14,
    /// The set ISO-IR 15 registers.
    Ir15,
    /// The set ISO-IR 16 registers.
    Ir16,
    /// The set ISO-IR 17 registers.
    Ir17,
    /// The set ISO-IR 18 registers.
    Ir18,
    /// The set ISO-IR 19 registers.
    Ir19,
    /// The set ISO-IR 21 registers.
    Ir21,
    /// The set ISO-IR 25 registers.
    Ir25,
    /// The set ISO-IR 26 registers.
    Ir26,
    /// The set ISO-IR 27 registers.
    Ir27,
    /// The set ISO-IR 31 registers.
    Ir31,
    /// The set ISO-IR 32 registers.
    Ir32,
    /// The set ISO-IR 33 registers.
    Ir33,
    /// The set ISO-IR 34 registers.
    Ir34,
    /// The set ISO-IR 35 registers.
    Ir35,
    /// The set ISO-IR 36 registers.
    Ir36,
    /// The set ISO-IR 37 registers.
    Ir37,
    /// The set ISO-IR 38 registers.
    Ir38,
    /// The set ISO-IR 39 registers.
    Ir39,
    /// The set ISO-IR 40 registers.
    Ir40,
    /// The set ISO-IR 42 registers.
    Ir42,
    /// The set ISO-IR 47 registers.
    Ir47,
    /// The set ISO-IR 48 registers.
    Ir48,
    /// The set ISO-IR 49 registers.
    Ir49,
    /// The set ISO-IR 50 registers.
    Ir50,
    /// The set ISO-IR 51 registers.
    Ir51,
    /// The set ISO-IR 53 registers.
    Ir53,
    /// The set ISO-IR 54 registers.
    Ir54,
    /// The set ISO-IR 55 registers.
    Ir55,
    /// The set ISO-IR 56 registers.
    Ir56,
    /// The set ISO-IR 57 registers.
    Ir57,
    /// The set ISO-IR 58 registers.
    Ir58,
    /// The set ISO-IR 59 registers.
    Ir59,
    /// The set ISO-IR 60 registers.
    Ir60,
    /// The set ISO-IR 61 registers.
    Ir61,
    /// The set ISO-IR 62 registers.
    Ir62,
    /// The set ISO-IR 63 registers.
    Ir63,
    /// The set ISO-IR 64 registers.
    Ir64,
    /// The set ISO-IR 65 registers.
    Ir65,
    /// The set ISO-IR 66 registers.
    Ir66,
    /// The set ISO-IR 67 registers.
    Ir67,
    /// The set ISO-IR 68 registers.
    Ir68,
    /// The set ISO-IR 69 registers.
    Ir69,
    /// The set ISO-IR 70 registers.
    Ir70,
    /// The set ISO-IR 71 registers.
    Ir71,
    /// The set ISO-IR 72 registers.
    Ir72,
    /// The set ISO-IR 73 registers.
    Ir73,
    /// The set ISO-IR 74 registers.
    Ir74,
    /// The set ISO-IR 77 registers.
    Ir77,
    /// The set ISO-IR 84 registers.
    Ir84,
    /// The set ISO-IR 85 registers.
    Ir85,
    /// The set ISO-IR 86 registers.
    Ir86,
    /// The set ISO-IR 87 registers.
    Ir87,
    /// The set ISO-IR 88 registers.
    Ir88,
    /// The set ISO-IR 89 registers.
    Ir89,
    /// The set ISO-IR 90 registers.
    Ir90,
    /// The set ISO-IR 91 registers.
    Ir91,
    /// The set ISO-IR 92 registers.
    Ir92,
    /// The set ISO-IR 93 registers.
    Ir93,
    /// The set ISO-IR 94 registers.
    Ir94,
    /// The set ISO-IR 95 registers.
    Ir95,
    /// The set ISO-IR 96 registers.
    Ir96,
    /// The set ISO-IR 98 registers.
    Ir98,
    /// The set ISO-IR 99 registers.
    Ir99,
    /// The set ISO-IR 100 registers.
    Ir100,
    /// The set ISO-IR 101 registers.
    Ir101,
    /// The set ISO-IR 102 registers.
    Ir102,
    /// The set ISO-IR 103 registers.
    Ir103,
    /// The set ISO-IR 104 registers.
    Ir104,
    /// The set ISO-IR 105 registers.
    Ir105,
    /// The set ISO-IR 106 registers.
    Ir106,
    /// The set ISO-IR 107 registers.
    Ir107,
    /// The set ISO-IR 108 registers.
    Ir108,
    /// The set ISO-IR 109 registers.
    Ir109,
    /// The set ISO-IR 110 registers.
    Ir110,
    /// The set ISO-IR 111 registers.
    Ir111,
    /// The set ISO-IR 121 registers.
    Ir121,
    /// The set ISO-IR 122 registers.
    Ir122,
    /// The set ISO-IR 123 registers.
    Ir123,
    /// The set ISO-IR 124 registers.
    Ir124,
    /// The set ISO-IR 125 registers.
    Ir125,
    /// The set ISO-IR 126 registers.
    Ir126,
    /// The set ISO-IR 127 registers.
    Ir127,
    /// The set ISO-IR 128 registers.
    Ir128,
    /// The set ISO-IR 129 registers.
    Ir129,
    /// The set ISO-IR 130 registers.
    Ir130,
    /// The set ISO-IR 131 registers.
    Ir131,
    /// The set ISO-IR 132 registers.
    Ir132,
    /// The set ISO-IR 133 registers.
    Ir133,
    /// The set ISO-IR 134 registers.
    Ir134,
    /// The set ISO-IR 135 registers.
    Ir135,
    /// The set ISO-IR 136 registers.
    Ir136,
    /// The set ISO-IR 137 registers.
    Ir137,
    /// The set ISO-IR 138 registers.
    Ir138,
    /// The set ISO-IR 139 registers.
    Ir139,
    /// The set ISO-IR 140 registers.
    Ir140,
    /// The set ISO-IR 141 registers.
    Ir141,
    /// The set ISO-IR 142 registers.
    Ir142,
    /// The set ISO-IR 143 registers.
    Ir143,
    /// The set ISO-IR 144 registers.
    Ir144,
    /// The set ISO-IR 145 registers.
    Ir145,
    /// The set ISO-IR 146 registers.
    Ir146,
    /// The set ISO-IR 147 registers.
    Ir147,
    /// The set ISO-IR 148 registers.
    Ir148,
    /// The set ISO-IR 149 registers.
    Ir149,
    /// The set ISO-IR 150 registers.
    Ir150,
    /// The set ISO-IR 151 registers.
    Ir151,
    /// The set ISO-IR 152 registers.
    Ir152,
    /// The set ISO-IR 153 registers.
    Ir153,
    /// The set ISO-IR 154 registers.
    Ir154,
    /// The set ISO-IR 155 registers.
    Ir155,
    /// The set ISO-IR 156 registers.
    Ir156,
    /// The set ISO-IR 157 registers.
    Ir157,
    /// The set ISO-IR 158 registers.
    Ir158,
    /// The set ISO-IR 159 registers.
    Ir159,
    /// The set ISO-IR 160 registers.
    Ir160,
    /// The set ISO-IR 161 registers.
    Ir161,
    /// The set ISO-IR 162 registers.
    Ir162,
    /// The set ISO-IR 163 registers.
    Ir163,
    /// The set ISO-IR 164 registers.
    Ir164,
    /// The set ISO-IR 165 registers.
    Ir165,
    /// The set ISO-IR 166 registers.
    Ir166,
    /// The set ISO-IR 167 registers.
    Ir167,
    /// The set ISO-IR 168 registers.
    Ir168,
    /// The set ISO-IR 169 registers.
    Ir169,
    /// The set ISO-IR 170 registers.
    Ir170,
    /// The set ISO-IR 171 registers.
    Ir171,
    /// The set ISO-IR 172 registers.
    Ir172,
    /// The set ISO-IR 173 registers.
    Ir173,
    /// The set ISO-IR 174 registers.
    Ir174,
    /// The set ISO-IR 175 registers.
    Ir175,
    /// The set ISO-IR 176 registers.
    Ir176,
    /// The set ISO-IR 177 registers.
    Ir177,
    /// The set ISO-IR 178 registers.
    Ir178,
    /// The set ISO-IR 179 registers.
    Ir179,
    /// The set ISO-IR 180 registers.
    Ir180,
    /// The set ISO-IR 181 registers.
    Ir181,
    /// The set ISO-IR 182 registers.
    Ir182,
    /// The set ISO-IR 183 registers.
    Ir183,
    /// The set ISO-IR 184 registers.
    Ir184,
    /// The set ISO-IR 185 registers.
    Ir185,
    /// The set ISO-IR 186 registers.
    Ir186,
    /// The set ISO-IR 187 registers.
    Ir187,
    /// The set ISO-IR 188 registers.
    Ir188,
    /// The set ISO-IR 189 registers.
    Ir189,
    /// The set ISO-IR 190 registers.
    Ir190,
    /// The set ISO-IR 191 registers.
    Ir191,
    /// The set ISO-IR 192 registers.
    Ir192,
    /// The set ISO-IR 193 registers.
    Ir193,
    /// The set ISO-IR 194 registers.
    Ir194,
    /// The set ISO-IR 195 registers.
    Ir195,
    /// The set ISO-IR 196 registers.
    Ir196,
    /// The set ISO-IR 197 registers.
    Ir197,
    /// The set ISO-IR 198 registers.
    Ir198,
    /// The set ISO-IR 199 registers.
    Ir199,
    /// The set ISO-IR 200 registers.
    Ir200,
    /// The set ISO-IR 201 registers.
    Ir201,
    /// The set ISO-IR 202 registers.
    Ir202,
    /// The set ISO-IR 203 registers.
    Ir203,
    /// The set ISO-IR 204 registers.
    Ir204,
    /// The set ISO-IR 205 registers.
    Ir205,
    /// The set ISO-IR 206 registers.
    Ir206,
    /// The set ISO-IR 207 registers.
    Ir207,
    /// The set ISO-IR 208 registers.
    Ir208,
    /// The set ISO-IR 209 registers.
    Ir209,
    /// The set ISO-IR 226 registers.
    Ir226,
    /// The set ISO-IR 227 registers.
    Ir227,
    /// The set ISO-IR 228 registers.
    Ir228,
    /// The set ISO-IR 229 registers.
    Ir229,
    /// The set ISO-IR 230 registers.
    Ir230,
    /// The set ISO-IR 231 registers.
    Ir231,
    /// The set ISO-IR 232 registers.
    Ir232,
    /// The set ISO-IR 233 registers.
    Ir233,
    /// The set ISO-IR 234 registers.
    Ir234,
    /// ISO-IR 67 or 124, two registrations of one final, which IRR chooses
    /// between.
    Ir67Or124,
    /// ISO-IR 72 or 173, two registrations of one final, which IRR chooses
    /// between.
    Ir72Or173,
    /// ISO-IR 87 or 168, two registrations of one final, which IRR chooses
    /// between.
    Ir87Or168,
    /// `DEC_SUPPLEMENTAL_GRAPHIC`: ESC I 2/5 3/5.
    DecSupplementalGraphic,
    /// `DEC_SPECIAL_GRAPHIC`: ESC I 3/0.
    DecSpecialGraphic,
    /// `DEC_TECHNICAL`: ESC I 3/14.
    DecTechnical,
    /// `DEC_UPSS`: ESC I 3/12.
    DecUpss,
    /// `DEC_CYRILLIC`: ESC I 2/6 3/4.
    DecCyrillic,
    /// `DEC_GREEK`: ESC I 2/2 3/15.
    DecGreek,
    /// `DEC_HEBREW`: ESC I 2/2 3/4.
    DecHebrew,
    /// `DEC_THAI`: ESC I 2/6 3/3.
    DecThai,
    /// `DEC_TURKISH`: ESC I 2/5 3/0.
    DecTurkish,
    /// `FRENCH_CANADIAN_NRCS`: ESC I 3/9.
    FrenchCanadianNrcs,
    /// `DUTCH_NRCS`: ESC I 3/4.
    DutchNrcs,
    /// `GREEK_NRCS`: ESC I 2/2 3/14.
    GreekNrcs,
    /// `HEBREW_NRCS`: ESC I 2/5 3/13.
    HebrewNrcs,
    /// `PORTUGUESE_NRCS`: ESC I 2/5 3/6.
    PortugueseNrcs,
    /// `RUSSIAN_NRCS`: ESC I 2/6 3/5.
    RussianNrcs,
    /// `SWISS_NRCS`: ESC I 3/13.
    SwissNrcs,
    /// `TURKISH_NRCS`: ESC I 2/5 3/2.
    TurkishNrcs,
    /// `SOFT_NRCS`: ESC I 2/5 3/3.
    SoftNrcs,
    /// EUC-TW's G2, a set of four bytes.
    EuctwG2,
    /// The Hong Kong character set's extension.
    HkcsExt,
    /// Microsoft's code page 950 extension of the UTC.
    Ms950UtcExt,
    /// `DEC_HPPCL`: DEC HPPCL emulation mode on DEC LJ250; ESC 2/5 3/8.
    DecHppcl,
    /// `DEC_IBM_PROPRINTER`: DEC PPLV2; ESC 2/5 3/13.
    DecIbmProprinter,
    /// `DEC_BARCODE`: DEC PPLV2; ESC 2/5 2/0 3/0.
    DecBarcode,
}

impl Charset {
    /// `DEC_KANJI_1978`, the set ISO-IR registers as [`Self::Ir42`] (G3 only:
    /// ESC 2/4 2/11 3/1).
    pub const DEC_KANJI_1978: Self = Self::Ir42;
    /// `DEC_KANJI_1983`, the set ISO-IR registers as [`Self::Ir87`] (G3 only:
    /// ESC 2/4 2/11 3/3).
    pub const DEC_KANJI_1983: Self = Self::Ir87;
    /// `AMERICAN_NRCS`, the set ISO-IR registers as [`Self::Ir6`].
    pub const AMERICAN_NRCS: Self = Self::Ir6;
    /// `BRITISH_NRCS`, the set ISO-IR registers as [`Self::Ir4`].
    pub const BRITISH_NRCS: Self = Self::Ir4;
    /// `FINNISH_NRCS`, the set ISO-IR registers as [`Self::Ir8_1`] (ESC I
    /// 3/5).
    pub const FINNISH_NRCS: Self = Self::Ir8_1;
    /// `FRENCH_NRCS`, the set ISO-IR registers as [`Self::Ir25`].
    pub const FRENCH_NRCS: Self = Self::Ir25;
    /// `GERMAN_NRCS`, the set ISO-IR registers as [`Self::Ir21`].
    pub const GERMAN_NRCS: Self = Self::Ir21;
    /// `ITALIAN_NRCS`, the set ISO-IR registers as [`Self::Ir15`].
    pub const ITALIAN_NRCS: Self = Self::Ir15;
    /// `NORWEGIAN_DANISH_NRCS`, the set ISO-IR registers as [`Self::Ir9_1`].
    pub const NORWEGIAN_DANISH_NRCS: Self = Self::Ir9_1;
    /// `SPANISH_NRCS`, the set ISO-IR registers as [`Self::Ir17`].
    pub const SPANISH_NRCS: Self = Self::Ir17;
    /// `SWEDISH_NRCS`, the set ISO-IR registers as [`Self::Ir11`] (ESC I
    /// 3/7).
    pub const SWEDISH_NRCS: Self = Self::Ir11;
    /// `ISO_GREEK_SUPPLEMENTAL`, the set ISO-IR registers as [`Self::Ir126`].
    pub const ISO_GREEK_SUPPLEMENTAL: Self = Self::Ir126;
    /// `ISO_HEBREW_SUPPLEMENTAL`, the set ISO-IR registers as
    /// [`Self::Ir138`].
    pub const ISO_HEBREW_SUPPLEMENTAL: Self = Self::Ir138;
    /// `ISO_LATIN_1_SUPPLEMENTAL`, the set ISO-IR registers as
    /// [`Self::Ir100`].
    pub const ISO_LATIN_1_SUPPLEMENTAL: Self = Self::Ir100;
    /// `ISO_LATIN_2_SUPPLEMENTAL`, the set ISO-IR registers as
    /// [`Self::Ir101`].
    pub const ISO_LATIN_2_SUPPLEMENTAL: Self = Self::Ir101;
    /// `ISO_LATIN_5_SUPPLEMENTAL`, the set ISO-IR registers as
    /// [`Self::Ir148`].
    pub const ISO_LATIN_5_SUPPLEMENTAL: Self = Self::Ir148;
    /// `ISO_LATIN_CYRILLIC_SUPPLEMENTAL`, the set ISO-IR registers as
    /// [`Self::Ir144`].
    pub const ISO_LATIN_CYRILLIC_SUPPLEMENTAL: Self = Self::Ir144;
}

/// The sets of 94 characters of the finals 3/0 to 7/13: ESC 2/8 to 2/11 F.
static GRAPHIC_94: [Charset; 78] = [
    Charset::DecSpecialGraphic,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::DutchNrcs,
    Charset::Ir8_1,
    Charset::Ir9_1,
    Charset::Ir11,
    Charset::None,
    Charset::FrenchCanadianNrcs,
    Charset::None,
    Charset::None,
    Charset::DecUpss,
    Charset::SwissNrcs,
    Charset::DecTechnical,
    Charset::None,
    Charset::Ir2,
    Charset::Ir4,
    Charset::Ir6,
    Charset::Ir8_1,
    Charset::Ir8_2,
    Charset::Ir9_1,
    Charset::Ir9_2,
    Charset::Ir10,
    Charset::Ir11,
    Charset::Ir13,
    Charset::Ir14,
    Charset::Ir21,
    Charset::Ir16,
    Charset::Ir39,
    Charset::Ir37,
    Charset::Ir38,
    Charset::Ir53,
    Charset::Ir54,
    Charset::Ir25,
    Charset::Ir55,
    Charset::Ir57,
    Charset::Ir27,
    Charset::Ir47,
    Charset::Ir49,
    Charset::Ir31,
    Charset::Ir15,
    Charset::Ir17,
    Charset::Ir18,
    Charset::Ir19,
    Charset::Ir50,
    Charset::Ir51,
    Charset::Ir59,
    Charset::Ir60,
    Charset::Ir61,
    Charset::Ir70,
    Charset::Ir71,
    Charset::Ir72Or173,
    Charset::Ir68,
    Charset::Ir69,
    Charset::Ir84,
    Charset::Ir85,
    Charset::Ir86,
    Charset::Ir88,
    Charset::Ir89,
    Charset::Ir90,
    Charset::Ir91,
    Charset::Ir92,
    Charset::Ir93,
    Charset::Ir94,
    Charset::Ir95,
    Charset::Ir96,
    Charset::Ir98,
    Charset::Ir99,
    Charset::Ir102,
    Charset::Ir103,
    Charset::Ir121,
    Charset::Ir122,
    Charset::Ir137,
    Charset::Ir141,
    Charset::Ir146,
    Charset::Ir128,
    Charset::Ir147,
];

/// The sets of 94 characters after the second intermediate 2/1, finals 4/0 to
/// 4/6.
static GRAPHIC_94_WITH_2_1: [Charset; 7] = [
    Charset::Ir150,
    Charset::Ir151,
    Charset::Ir170,
    Charset::Ir207,
    Charset::Ir230,
    Charset::Ir231,
    Charset::Ir232,
];

/// The sets of 94 characters after the second intermediate 2/2, finals 3/0 to
/// 3/15.
static GRAPHIC_94_WITH_2_2: [Charset; 16] = [
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::DecHebrew,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::GreekNrcs,
    Charset::DecGreek,
];

/// The sets of 94 characters after the second intermediate 2/5, finals 3/0 to
/// 3/15.
static GRAPHIC_94_WITH_2_5: [Charset; 16] = [
    Charset::DecTurkish,
    Charset::None,
    Charset::TurkishNrcs,
    Charset::SoftNrcs,
    Charset::None,
    Charset::DecSupplementalGraphic,
    Charset::PortugueseNrcs,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::HebrewNrcs,
    Charset::None,
    Charset::None,
];

/// The sets of 94 characters after the second intermediate 2/6, finals 3/0 to
/// 3/15.
static GRAPHIC_94_WITH_2_6: [Charset; 16] = [
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::DecThai,
    Charset::DecCyrillic,
    Charset::RussianNrcs,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
];

/// The sets of 96 characters of the finals 3/0 to 7/13: ESC 2/13 to 2/15 F.
static GRAPHIC_96: [Charset; 78] = [
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::DecUpss,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::Ir111,
    Charset::Ir100,
    Charset::Ir101,
    Charset::Ir109,
    Charset::Ir110,
    Charset::Ir123,
    Charset::Ir126,
    Charset::Ir127,
    Charset::Ir138,
    Charset::Ir139,
    Charset::Ir142,
    Charset::Ir143,
    Charset::Ir144,
    Charset::Ir148,
    Charset::Ir152,
    Charset::Ir153,
    Charset::Ir154,
    Charset::Ir155,
    Charset::Ir156,
    Charset::Ir164,
    Charset::Ir166,
    Charset::Ir167,
    Charset::Ir157,
    Charset::None,
    Charset::Ir158,
    Charset::Ir179,
    Charset::Ir180,
    Charset::Ir181,
    Charset::Ir182,
    Charset::Ir197,
    Charset::Ir198,
    Charset::Ir199,
    Charset::Ir200,
    Charset::Ir201,
    Charset::Ir203,
    Charset::Ir204,
    Charset::Ir205,
    Charset::Ir206,
    Charset::Ir226,
    Charset::Ir208,
    Charset::Ir209,
    Charset::Ir227,
    Charset::Ir234,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::Ir129,
];

/// The multibyte sets of the finals 3/0 to 5/1: ESC 2/4 2/8 to 2/11 F, and ESC
/// 2/4 F for 4/0 to 4/2, an earlier ISO 2022's G0.
static GRAPHIC_94_N: [Charset; 34] = [
    Charset::None,
    Charset::Ir42,
    Charset::None,
    Charset::Ir87,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::Ir42,
    Charset::Ir58,
    Charset::Ir87Or168,
    Charset::Ir149,
    Charset::Ir159,
    Charset::Ir165,
    Charset::Ir169,
    Charset::Ir171,
    Charset::Ir172,
    Charset::Ir183,
    Charset::Ir184,
    Charset::Ir185,
    Charset::Ir186,
    Charset::Ir187,
    Charset::Ir202,
    Charset::Ir228,
    Charset::Ir229,
    Charset::Ir233,
];

/// The multibyte sets after the third intermediate 2/1, finals 3/0 to 3/3,
/// which ISO-IR does not register.
static GRAPHIC_94_N_WITH_2_1: [Charset; 4] = [
    Charset::None,
    Charset::EuctwG2,
    Charset::HkcsExt,
    Charset::Ms950UtcExt,
];

/// The sets of C0 controls, ESC 2/1 F, finals 4/0 to 4/12.
static CONTROL_C0: [Charset; 13] = [
    Charset::Ir1,
    Charset::Ir7,
    Charset::Ir48,
    Charset::Ir26,
    Charset::Ir36,
    Charset::Ir106,
    Charset::Ir74,
    Charset::Ir104,
    Charset::Ir130,
    Charset::Ir132,
    Charset::Ir134,
    Charset::Ir135,
    Charset::Ir140,
];

/// The sets of C1 controls, ESC 2/2 F, finals 4/0 to 4/8.
static CONTROL_C1: [Charset; 9] = [
    Charset::Ir56,
    Charset::Ir73,
    Charset::Ir67Or124,
    Charset::Ir77,
    Charset::Ir133,
    Charset::Ir40,
    Charset::Ir136,
    Charset::Ir105,
    Charset::Ir107,
];

/// The other coding systems with the standard return, ESC 2/5 F, finals 3/0 to
/// 4/8.
static OTHER_CODING_SYSTEMS: [Charset; 25] = [
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::DecHppcl,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::None,
    Charset::DecIbmProprinter,
    Charset::None,
    Charset::None,
    Charset::Return,
    Charset::Ir108,
    Charset::Ir178,
    Charset::Ir131,
    Charset::Ir145,
    Charset::Ir160,
    Charset::Ir161,
    Charset::Ir196,
    Charset::Ir188,
];

/// The other coding systems with the standard return, ESC 2/5 2/0 F, final 3/0.
static OTHER_CODING_SYSTEMS_WITH_2_0: [Charset; 1] = [Charset::DecBarcode];

/// The other coding systems without the standard return, ESC 2/5 2/15 F, finals
/// 4/0 to 4/12.
static OTHER_CODING_SYSTEMS_WITH_2_15: [Charset; 13] = [
    Charset::Ir162,
    Charset::Ir163,
    Charset::Ir125,
    Charset::Ir174,
    Charset::Ir175,
    Charset::Ir176,
    Charset::Ir177,
    Charset::Ir190,
    Charset::Ir191,
    Charset::Ir192,
    Charset::Ir193,
    Charset::Ir194,
    Charset::Ir195,
];

/// The packed intermediate 2/0, space: a DRCS.
const SPACE: u32 = 1;
/// The packed intermediate 2/1, `!`.
const BANG: u32 = 2;
/// The packed intermediate 2/2, `"`.
const DOUBLE_QUOTE: u32 = 3;
/// The packed intermediate 2/3, `#`.
const HASH: u32 = 4;
/// The packed intermediate 2/4, `$`.
const DOLLAR: u32 = 5;
/// The packed intermediate 2/5, `%`.
const PERCENT: u32 = 6;
/// The packed intermediate 2/6, `&`.
const AMPERSAND: u32 = 7;
/// The packed intermediate 2/8, `(`.
const OPEN_PARENTHESIS: u32 = 9;
/// The packed intermediate 2/11, `+`.
const PLUS: u32 = 12;
/// The packed intermediate 2/12, `,`.
const COMMA: u32 = 13;
/// The packed intermediate 2/13, `-`.
const MINUS: u32 = 14;
/// The packed intermediate 2/15, `/`.
const SLASH: u32 = 16;

/// The set of `table`, whose first final is `start`, at the final
/// `terminator`; `None` outside it.
fn at(table: &[Charset], start: u32, terminator: u32) -> Option<Charset> {
    let index = usize::try_from(terminator.checked_sub(start)?).ok()?;
    table.get(index).copied()
}

/// The empty set for the final 7/14, which ECMA-35 section 14.1 gives it,
/// or no set (VTE's `charset_empty_or_none`).
const fn empty_or_none(terminator: u32) -> Charset {
    if terminator == 0x7e {
        Charset::Empty
    } else {
        Charset::None
    }
}

/// The set of 94 characters of the final `terminator` after the first
/// intermediate, `later` being the intermediates after that (VTE's
/// `parse_charset_94`).
fn graphic_94(terminator: u32, later: u32) -> Charset {
    let rest = later_intermediates(later);
    let found = match (first_intermediate(later), rest) {
        (0, 0) => at(&GRAPHIC_94, 0x30, terminator),
        (SPACE, _) => return Charset::Drcs,
        (BANG, 0) => at(&GRAPHIC_94_WITH_2_1, 0x40, terminator),
        (DOUBLE_QUOTE, 0) => at(&GRAPHIC_94_WITH_2_2, 0x30, terminator),
        (PERCENT, 0) => at(&GRAPHIC_94_WITH_2_5, 0x30, terminator),
        (AMPERSAND, 0) => at(&GRAPHIC_94_WITH_2_6, 0x30, terminator),
        _ => None,
    };
    found.unwrap_or_else(|| empty_or_none(terminator))
}

/// The multibyte set of the final `terminator` after the intermediate
/// that chooses its slot (VTE's `parse_charset_94_n`).
fn graphic_94_n(terminator: u32, later: u32) -> Charset {
    let found = match (first_intermediate(later), later_intermediates(later)) {
        (0, 0) => at(&GRAPHIC_94_N, 0x30, terminator),
        (SPACE, _) => return Charset::Drcs,
        (BANG, 0) => at(&GRAPHIC_94_N_WITH_2_1, 0x30, terminator),
        _ => None,
    };
    found.unwrap_or_else(|| empty_or_none(terminator))
}

/// The set of 96 characters of the final `terminator` (VTE's
/// `parse_charset_96`).
fn graphic_96(terminator: u32, later: u32) -> Charset {
    let found = match (first_intermediate(later), later_intermediates(later)) {
        (0, 0) => at(&GRAPHIC_96, 0x30, terminator),
        (SPACE, _) => return Charset::Drcs,
        _ => None,
    };
    found.unwrap_or_else(|| empty_or_none(terminator))
}

/// The multibyte set of 96 characters of the final `terminator`: only a
/// DRCS, none being registered (VTE's `parse_charset_96_n`).
const fn graphic_96_n(terminator: u32, later: u32) -> Charset {
    if first_intermediate(later) == SPACE {
        Charset::Drcs
    } else {
        empty_or_none(terminator)
    }
}

/// The other coding system of the final `terminator` (VTE's
/// `parse_charset_ocs`).
fn other_coding_system(terminator: u32, later: u32) -> Charset {
    let found = match (first_intermediate(later), later_intermediates(later)) {
        (0, 0) => at(&OTHER_CODING_SYSTEMS, 0x30, terminator),
        (SPACE, 0) => at(&OTHER_CODING_SYSTEMS_WITH_2_0, 0x30, terminator),
        (SLASH, 0) => at(&OTHER_CODING_SYSTEMS_WITH_2_15, 0x40, terminator),
        _ => None,
    };
    found.unwrap_or(Charset::None)
}

/// The set of controls of the final `terminator`, the first intermediate
/// `!` for C0 and `"` for C1 (VTE's `parse_charset_control`).
fn control(terminator: u32, intermediates: u32) -> Charset {
    let found = match (
        first_intermediate(intermediates),
        later_intermediates(intermediates),
    ) {
        (BANG, 0) => at(&CONTROL_C0, 0x40, terminator),
        (DOUBLE_QUOTE, 0) => at(&CONTROL_C1, 0x40, terminator),
        _ => None,
    };
    found.unwrap_or_else(|| empty_or_none(terminator))
}

/// The slot an intermediate from `base` designates into, its distance
/// from `base`.
fn slot(intermediate: u32, base: u32) -> u8 {
    u8::try_from(intermediate.saturating_sub(base)).unwrap_or(0)
}

/// The function, the character set and the slot of the escape sequence of
/// final `terminator` and the packed intermediates `intermediates` (VTE's
/// `parse_host_escape`): a designation's set and slot, or for any other
/// function [`Charset::None`] and slot 0.
pub(crate) fn escape(terminator: char, intermediates: u32) -> (Command, Charset, u8) {
    let raw = u32::from(terminator);
    let first = first_intermediate(intermediates);
    let later = later_intermediates(intermediates);
    match first {
        // The single control functions, and DEC's of `#`.
        0 | HASH => (
            super::commands::escape(terminator, intermediates),
            Charset::None,
            0,
        ),
        // Announce code structure.
        SPACE if later == 0 => (Command::Acs, Charset::None, 0),
        // Designate a set of C0 or C1 controls.
        BANG | DOUBLE_QUOTE => (Command::Cnd, control(raw, intermediates), slot(first, BANG)),
        DOLLAR => {
            let second = first_intermediate(later);
            let rest = later_intermediates(later);
            match second {
                // ESC 2/4 4/0, 4/1 and 4/2 designate G0, as an earlier
                // ISO 2022 wrote them.
                0 if matches!(terminator, '@' | 'A' | 'B') => {
                    (Command::Gndmm, graphic_94_n(raw, rest), 0)
                }
                OPEN_PARENTHESIS..=PLUS => (
                    Command::Gndmm,
                    graphic_94_n(raw, rest),
                    slot(second, OPEN_PARENTHESIS),
                ),
                MINUS..=SLASH => (Command::Gndmm, graphic_96_n(raw, rest), slot(second, COMMA)),
                _ => (Command::None, Charset::None, 0),
            }
        }
        // Designate another coding system.
        PERCENT => (Command::Docs, other_coding_system(raw, later), 0),
        // Identify revised registration.
        AMPERSAND if later == 0 => (Command::Irr, Charset::None, 0),
        // Designate a set of 94 characters into G0 to G3.
        OPEN_PARENTHESIS..=PLUS => (
            Command::Gndm,
            graphic_94(raw, later),
            slot(first, OPEN_PARENTHESIS),
        ),
        // Designate a set of 96 characters into G1 to G3.
        MINUS..=SLASH => (Command::Gndm, graphic_96(raw, later), slot(first, COMMA)),
        _ => (Command::None, Charset::None, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CONTROL_C0, CONTROL_C1, Charset, Command, GRAPHIC_94, GRAPHIC_94_N, GRAPHIC_94_N_WITH_2_1,
        GRAPHIC_94_WITH_2_1, GRAPHIC_94_WITH_2_2, GRAPHIC_94_WITH_2_5, GRAPHIC_94_WITH_2_6,
        GRAPHIC_96, OTHER_CODING_SYSTEMS, OTHER_CODING_SYSTEMS_WITH_2_0,
        OTHER_CODING_SYSTEMS_WITH_2_15,
    };
    use crate::parser::{Kind, Parser, SequenceBuilder};

    /// A character of the ASCII range by its code.
    fn ascii(code: u32) -> char {
        char::from_u32(code).unwrap_or('\0')
    }

    /// Parses the escape sequence of `intermediates` and `terminator`:
    /// that it designates `charset` into `slot` by `command` (VTE's
    /// `test_seq_esc_charset` of six arguments).
    fn check_one(
        terminator: u32,
        intermediates: &[u32],
        command: Command,
        charset: Charset,
        slot: u8,
    ) {
        let mut builder = SequenceBuilder::new(Kind::Escape, ascii(terminator));
        for &intermediate in intermediates {
            builder.append_intermediate(ascii(intermediate));
        }
        let mut parser = Parser::new();
        let mut kind = Kind::None;
        for character in builder.to_text(false).chars() {
            kind = parser.feed(character);
        }
        let sequence = parser.sequence();
        assert_eq!(kind, Kind::Escape);
        assert_eq!(sequence.terminator(), ascii(terminator));
        let at = (terminator, intermediates);
        assert_eq!(sequence.command(), command, "{at:x?}");
        assert_eq!(sequence.charset(), charset, "{at:x?}");
        assert_eq!(sequence.slot(), slot, "{at:x?}");
    }

    /// Parses the escape sequences of `intermediates` and every final: the
    /// set of `table` from `start`, else the empty set for 7/14 unless a
    /// coding system or a DRCS is designated, else `default` (VTE's
    /// `test_seq_esc_charset` of eight arguments).
    fn check(
        intermediates: &[u32],
        table: &[Charset],
        start: u32,
        command: Command,
        default: Charset,
        slot: u8,
    ) {
        for terminator in 0x30_u32..0x7f {
            let index = terminator
                .checked_sub(start)
                .and_then(|index| usize::try_from(index).ok());
            let charset = match index.and_then(|index| table.get(index)) {
                Some(&charset) => charset,
                None if terminator == 0x7e
                    && command != Command::Docs
                    && default != Charset::Drcs =>
                {
                    Charset::Empty
                }
                None => default,
            };
            check_one(terminator, intermediates, command, charset, slot);
        }
    }

    /// Verifies: REQ-TERMINAL-1. Technique: exhaustive. Oracle: VTE 0.80.1's
    /// parser-test (`test_seq_esc_charset_94`).
    #[test]
    fn each_set_of_94_characters_is_designated_into_its_slot() {
        for first in 0x28_u32..=0x2b {
            let slot = u8::try_from(first - 0x28).unwrap_or(0);
            let none = Charset::None;
            check(&[first], &GRAPHIC_94, 0x30, Command::Gndm, none, slot);
            check(&[first, 0x20], &[], 0, Command::Gndm, Charset::Drcs, slot);
            check(
                &[first, 0x21],
                &GRAPHIC_94_WITH_2_1,
                0x40,
                Command::Gndm,
                none,
                slot,
            );
            check(
                &[first, 0x22],
                &GRAPHIC_94_WITH_2_2,
                0x30,
                Command::Gndm,
                none,
                slot,
            );
            check(&[first, 0x23], &[], 0x30, Command::Gndm, none, slot);
            check(
                &[first, 0x25],
                &GRAPHIC_94_WITH_2_5,
                0x30,
                Command::Gndm,
                none,
                slot,
            );
            check(
                &[first, 0x26],
                &GRAPHIC_94_WITH_2_6,
                0x30,
                Command::Gndm,
                none,
                slot,
            );
            check(&[first, 0x27], &[], 0, Command::Gndm, none, slot);
        }
    }

    /// Verifies: REQ-TERMINAL-1. Technique: exhaustive. Oracle: VTE 0.80.1's
    /// parser-test (`test_seq_esc_charset_96`).
    #[test]
    fn each_set_of_96_characters_is_designated_into_its_slot() {
        for first in 0x2d_u32..=0x2f {
            let slot = u8::try_from(first - 0x2c).unwrap_or(0);
            check(
                &[first],
                &GRAPHIC_96,
                0x30,
                Command::Gndm,
                Charset::None,
                slot,
            );
            check(&[first, 0x20], &[], 0, Command::Gndm, Charset::Drcs, slot);
            for second in (0x21..0x28).filter(|&second| second != 0x24 && second != 0x25) {
                check(&[first, second], &[], 0, Command::Gndm, Charset::None, slot);
            }
        }
    }

    /// Verifies: REQ-TERMINAL-1. Technique: exhaustive. Oracle: VTE 0.80.1's
    /// parser-test (`test_seq_esc_charset_94_n`).
    #[test]
    fn each_multibyte_set_of_94_characters_is_designated_into_its_slot() {
        for second in 0x28_u32..=0x2b {
            let slot = u8::try_from(second - 0x28).unwrap_or(0);
            let none = Charset::None;
            check(
                &[0x24, second],
                &GRAPHIC_94_N,
                0x30,
                Command::Gndmm,
                none,
                slot,
            );
            check(
                &[0x24, second, 0x20],
                &[],
                0,
                Command::Gndmm,
                Charset::Drcs,
                slot,
            );
            let with = &GRAPHIC_94_N_WITH_2_1;
            check(
                &[0x24, second, 0x21],
                with,
                0x30,
                Command::Gndmm,
                none,
                slot,
            );
            for third in (0x22..0x28).filter(|&third| third != 0x24) {
                check(&[0x24, second, third], &[], 0, Command::Gndmm, none, slot);
            }
        }
        for terminator in 0x40..=0x42 {
            let charset = GRAPHIC_94_N[usize::try_from(terminator - 0x30).unwrap_or(0)];
            check_one(terminator, &[0x24], Command::Gndmm, charset, 0);
        }
    }

    /// Verifies: REQ-TERMINAL-1. Technique: exhaustive. Oracle: VTE 0.80.1's
    /// parser-test (`test_seq_esc_charset_96_n`).
    #[test]
    fn each_multibyte_set_of_96_characters_is_designated_into_its_slot() {
        for second in 0x2d_u32..=0x2f {
            let slot = u8::try_from(second - 0x2c).unwrap_or(0);
            check(&[0x24, second], &[], 0, Command::Gndmm, Charset::None, slot);
            check(
                &[0x24, second, 0x20],
                &[],
                0,
                Command::Gndmm,
                Charset::Drcs,
                slot,
            );
            for third in 0x21..0x28 {
                check(
                    &[0x24, second, third],
                    &[],
                    0,
                    Command::Gndmm,
                    Charset::None,
                    slot,
                );
            }
        }
    }

    /// Verifies: REQ-TERMINAL-1. Technique: exhaustive. Oracle: VTE 0.80.1's
    /// parser-test (`test_seq_esc_charset_control`).
    #[test]
    fn each_set_of_controls_is_designated_as_c0_or_c1() {
        check(&[0x21], &CONTROL_C0, 0x40, Command::Cnd, Charset::None, 0);
        check(&[0x22], &CONTROL_C1, 0x40, Command::Cnd, Charset::None, 1);
    }

    /// Verifies: REQ-TERMINAL-1. Technique: exhaustive. Oracle: VTE 0.80.1's
    /// parser-test (`test_seq_esc_charset_other`).
    #[test]
    fn each_other_coding_system_is_designated() {
        let none = Charset::None;
        check(&[0x25], &OTHER_CODING_SYSTEMS, 0x30, Command::Docs, none, 0);
        let with = &OTHER_CODING_SYSTEMS_WITH_2_0;
        check(&[0x25, 0x20], with, 0x30, Command::Docs, none, 0);
        let with = &OTHER_CODING_SYSTEMS_WITH_2_15;
        check(&[0x25, 0x2f], with, 0x40, Command::Docs, none, 0);
    }

    /// Verifies: REQ-TERMINAL-1. Technique: specification. Oracle: VTE
    /// 0.80.1's parser.cc (`parse_host_escape`): announcements and
    /// identifications designate no set, and an intermediate of no
    /// designation codes for nothing.
    #[test]
    fn escapes_that_designate_no_set_code_for_their_function_or_none() {
        check_one(0x46, &[0x20], Command::Acs, Charset::None, 0);
        check_one(0x40, &[0x26], Command::Irr, Charset::None, 0);
        check_one(0x40, &[0x24, 0x21], Command::None, Charset::None, 0);
        check_one(0x40, &[0x2c], Command::None, Charset::None, 0);
        check_one(0x40, &[0x20, 0x21], Command::None, Charset::None, 0);
        check_one(0x40, &[0x26, 0x21], Command::None, Charset::None, 0);
        check_one(0x30, &[0x24], Command::None, Charset::None, 0);
        check_one(0x42, &[0x25, 0x21], Command::Docs, Charset::None, 0);
        check_one(0x42, &[0x28, 0x21, 0x21], Command::Gndm, Charset::None, 0);
        check_one(
            0x42,
            &[0x24, 0x28, 0x21, 0x21],
            Command::Gndmm,
            Charset::None,
            0,
        );
        assert_eq!(Charset::DEC_KANJI_1983, Charset::Ir87);
    }
}
