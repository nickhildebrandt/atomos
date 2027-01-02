// SPDX-License-Identifier: GPL-3.0-or-later

//! The encodings a document is read and saved in, held to the sources the
//! module names: Windows' ANSI code page of each locale, the signatures of
//! the formats that are not text, Unicode's byte order marks, the UTF-8
//! check against the standard library's, and ISO 8859-1, which is
//! Unicode's first 256 code points.

use std::cell::Cell;

use atomos_text_editor_model::encoding::{
    Choice, HEAD, ISO_8859_1, OFFERED, Reading, Region, Sniffed, Step, UTF_8, UTF_16, UTF_32,
    Utf8Check, WINDOWS_1252, after, escaped, escaped_length, find, holds, latin1, latin1_length,
    legacy, nul_escaped, nul_escaped_length, reading, sniff, unencodable, unencodable_in,
};
use proptest::prelude::*;

/// Windows' ANSI code page of a locale (`LOCALE_IDEFAULTANSICODEPAGE`, as
/// Microsoft's National Language Support tables give it), 0 for a locale
/// written in Unicode alone.
const CODE_PAGES: [(&str, u16); 22] = [
    ("de_DE.UTF-8", 1252),
    ("en_US.UTF-8", 1252),
    ("fr_FR.UTF-8", 1252),
    ("pl_PL.UTF-8", 1250),
    ("cs_CZ.UTF-8", 1250),
    ("hu_HU.UTF-8", 1250),
    ("ru_RU.UTF-8", 1251),
    ("uk_UA.UTF-8", 1251),
    ("el_GR.UTF-8", 1253),
    ("tr_TR.UTF-8", 1254),
    ("he_IL.UTF-8", 1255),
    ("ar_EG.UTF-8", 1256),
    ("fa_IR.UTF-8", 1256),
    ("lt_LT.UTF-8", 1257),
    ("vi_VN.UTF-8", 1258),
    ("th_TH.UTF-8", 874),
    ("ja_JP.UTF-8", 932),
    ("zh_CN.UTF-8", 936),
    ("ko_KR.UTF-8", 949),
    ("zh_TW.UTF-8", 950),
    ("hi_IN.UTF-8", 0),
    ("ka_GE.UTF-8", 0),
];

/// GtkSourceView's name of a Windows code page; Thai's 874 is read as
/// TIS-620, which GtkSourceView lists, and a locale without one as
/// Windows-1252.
fn charset_of(code_page: u16) -> String {
    match code_page {
        0 => "WINDOWS-1252".to_owned(),
        874 => "TIS-620".to_owned(),
        932 => "CP932".to_owned(),
        936 => "GBK".to_owned(),
        949 => "UHC".to_owned(),
        950 => "BIG5".to_owned(),
        page => format!("WINDOWS-{page}"),
    }
}

/// The legacy set of each locale is the code page Windows gives it.
#[test]
fn each_locale_s_legacy_set_is_its_windows_code_page() {
    for (locale, code_page) in CODE_PAGES {
        assert_eq!(legacy(locale).charset, charset_of(code_page), "{locale}");
    }
}

/// The list holds no set twice, neither UTF-7 nor UCS-2 or UCS-4, and every
/// registered name once.
#[test]
fn no_encoding_is_offered_twice_nor_one_that_went() {
    for (at, encoding) in OFFERED.iter().enumerate() {
        for other in &OFFERED[at + 1..] {
            assert_ne!(encoding.charset, other.charset);
            assert_ne!(encoding.registered, other.registered);
        }
    }
    for gone in ["UTF-7", "UCS-2", "UCS-4", "KOI8R"] {
        assert_eq!(find(gone), None, "{gone}");
    }
    assert_eq!(find("windows-1252"), Some(WINDOWS_1252));
    assert_eq!(WINDOWS_1252.region, Region::WesternEuropean);
}

/// Unicode's encodings and GB18030 hold every character; no legacy set
/// does.
#[test]
fn only_unicode_s_encodings_and_gb18030_hold_every_character() {
    let universal: Vec<&str> = OFFERED
        .iter()
        .filter(|encoding| encoding.holds_every_character())
        .map(|encoding| encoding.charset)
        .collect();
    assert_eq!(
        universal,
        [
            "UTF-8", "UTF-16", "UTF-16BE", "UTF-16LE", "UTF-32", "GB18030"
        ]
    );
}

/// The PNG signature (PNG, section 5.2) and its IHDR chunk's length, and
/// an ELF header (System V ABI, `e_ident`): a NUL early, not text.
#[test]
fn a_picture_and_a_program_are_not_text() {
    let png = [
        0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0x0d, b'I', b'H', b'D', b'R',
    ];
    assert_eq!(sniff(&png), Sniffed::NotText);
    assert_eq!(sniff(b"\x7fELF\x02\x01\x01\x00"), Sniffed::NotText);
    assert_eq!(reading(Sniffed::NotText, false, WINDOWS_1252), None);
}

/// Unicode's byte order marks name their encoding (Unicode 16.0, table
/// 23-4), UTF-32's before UTF-16's, whose little-endian mark begins it;
/// the NULs of UTF-16's text are no sign of binary content then.
#[test]
fn a_byte_order_mark_names_its_encoding() {
    assert_eq!(sniff(b"\xef\xbb\xbfhi"), Sniffed::Marked(UTF_8));
    assert_eq!(sniff(b"\xfe\xff\x00h\x00i"), Sniffed::Marked(UTF_16));
    assert_eq!(sniff(b"\xff\xfeh\x00i\x00"), Sniffed::Marked(UTF_16));
    assert_eq!(
        sniff(b"\x00\x00\xfe\xff\x00\x00\x00h"),
        Sniffed::Marked(UTF_32)
    );
    assert_eq!(
        sniff(b"\xff\xfe\x00\x00h\x00\x00\x00"),
        Sniffed::Marked(UTF_32)
    );
    assert_eq!(sniff(b"\x1f\x8b\x08\x00\x00"), Sniffed::Compressed);
    assert_eq!(sniff(b""), Sniffed::Unmarked);
}

/// Only the first [`HEAD`] bytes are looked at.
#[test]
fn a_nul_past_the_head_is_not_looked_at() {
    let mut late = vec![b'a'; HEAD];
    late.push(0);
    assert_eq!(sniff(&late), Sniffed::Unmarked);
    late[HEAD - 1] = 0;
    assert_eq!(sniff(&late), Sniffed::NotText);
}

/// The choice of `reading` by `step`.
const fn choice(reading: Reading, step: Step) -> Choice {
    Choice { reading, step }
}

/// Each way a file is read, with the step of the reading order that chose
/// it: UTF-8 by the loader, by its mark or by its bytes; a gzip unpacked by
/// the loader; a mark's Unicode or the legacy set converted; a UTF-8 mark
/// over bytes that are not UTF-8 shown.
#[test]
fn a_file_is_read_in_unicode_else_in_its_language_s_legacy_set() {
    let polish = legacy("pl_PL.UTF-8");
    assert_eq!(
        reading(Sniffed::Unmarked, true, polish),
        Some(choice(Reading::Loader, Step::Utf8))
    );
    assert_eq!(
        reading(Sniffed::Unmarked, false, polish),
        Some(choice(Reading::Converted(polish), Step::Legacy))
    );
    assert_eq!(
        reading(Sniffed::Marked(UTF_8), true, polish),
        Some(choice(Reading::Loader, Step::ByteOrderMark))
    );
    assert_eq!(
        reading(Sniffed::Marked(UTF_8), false, polish),
        Some(choice(Reading::Shown, Step::Codes))
    );
    assert_eq!(
        reading(Sniffed::Marked(UTF_16), false, polish),
        Some(choice(Reading::Converted(UTF_16), Step::ByteOrderMark))
    );
    assert_eq!(
        reading(Sniffed::Compressed, false, polish),
        Some(choice(Reading::Loader, Step::Unpacked))
    );
}

/// A file without a mark the legacy set does not read is read in ISO 8859-1
/// last, which reads every byte (the coordinator's ruling of 2026-12-28); a
/// file a mark names is shown as codes, as no other set is its own.
#[test]
fn a_file_no_legacy_set_reads_is_read_in_latin_1_last() {
    assert_eq!(
        after(Sniffed::Unmarked),
        choice(Reading::Converted(ISO_8859_1), Step::LastResort)
    );
    for sniffed in [
        Sniffed::Marked(UTF_8),
        Sniffed::Marked(UTF_16),
        Sniffed::Compressed,
        Sniffed::NotText,
    ] {
        assert_eq!(
            after(sniffed),
            choice(Reading::Shown, Step::Codes),
            "{sniffed:?}"
        );
    }
    assert_eq!(ISO_8859_1.charset, "ISO-8859-1");
    assert_eq!(find("iso-8859-1"), Some(ISO_8859_1));
    assert_eq!(latin1(b"caf\xe9 \x81"), "caf\u{e9} \u{81}");
}

/// The step that chooses how the file of `bytes` is read, as the program
/// looks at it -- its first bytes sniffed, all of it checked for UTF-8 --
/// in a German session, whose legacy set is Windows-1252.
fn step_of(bytes: &[u8]) -> Option<Step> {
    let mut check = Utf8Check::new();
    check.feed(bytes);
    reading(sniff(bytes), check.finish(), legacy("de_DE.UTF-8")).map(|chosen| chosen.step)
}

/// Verifies: M22.833. Technique: partition over files as they are written --
/// UTF-8 with one stray byte and with two (Windows' "FF FE" among them), ISO
/// 8859-1 and Windows-1252 from Python's codecs; UTF-8 without and with its
/// mark, UTF-16 with its mark. Oracle: specification (the reading order of the
/// module's head).
///
/// The step that chose a file's encoding is named by the model: the legacy set
/// for a file without a mark that is not UTF-8 (clarity round 35, root V), else
/// the mark or UTF-8.
#[test]
fn a_file_not_utf8_without_a_mark_is_read_in_the_legacy_set_and_says_so() {
    let mut stray = "Stra\u{df}e Nr. 5 \u{2026} Ende \u{e4}".as_bytes().to_vec();
    stray.insert(10, 0xff);
    assert_eq!(step_of(&stray), Some(Step::Legacy), "one stray byte");
    stray.insert(11, 0xfe);
    assert_eq!(step_of(&stray), Some(Step::Legacy), "two stray bytes");
    // "Stra\u{df}e \u{e4}" in ISO 8859-1 and "5 \u{20ac} \u{2013}" in
    // Windows-1252, as Python's `latin-1` and `cp1252` codecs write them.
    assert_eq!(step_of(b"Stra\xdfe \xe4"), Some(Step::Legacy));
    assert_eq!(step_of(b"5 \x80 \x96"), Some(Step::Legacy));
    assert_eq!(
        step_of("Stra\u{df}e".as_bytes()),
        Some(Step::Utf8),
        "UTF-8 throughout"
    );
    assert_eq!(
        step_of(b"\xef\xbb\xbfStra\xc3\x9fe"),
        Some(Step::ByteOrderMark)
    );
    assert_eq!(
        step_of(b"\xff\xfeS\x00t\x00r\x00a\x00\xdf\x00e\x00"),
        Some(Step::ByteOrderMark)
    );
}

/// A byte that is no UTF-8 is shown as GtkSourceView shows it.
#[test]
fn a_byte_that_is_no_utf8_is_shown_as_its_code() {
    assert_eq!(escaped(b"caf\xe9 \x81\xff!"), "caf\\E9 \\81\\FF!");
    assert_eq!(escaped("\u{20ac}".as_bytes()), "\u{20ac}");
    assert_eq!(
        escaped(b"a\0b\xff"),
        "a\\00b\\FF",
        "a NUL as the loader shows it"
    );
    assert_eq!(nul_escaped("a\0b"), Some("a\\00b".to_owned()));
    assert_eq!(nul_escaped("ab"), None);
}

/// Verifies: R12.7. Technique: boundary. Oracle: specification.
///
/// What a shown, a last-resort or a NUL-escaped text grows to is counted
/// before it is built, to a bound: a text of the bound's length is
/// counted whole, and one a byte longer is refused with the count that
/// first passed the bound -- the width of the byte that passed it added,
/// three for a code, two for a Latin-1 letter past ASCII.
#[test]
fn a_grown_text_is_counted_to_its_bound_before_it_is_built() {
    let codes = b"a\xff\0b";
    let length = u64::try_from(escaped(codes).len()).unwrap_or(u64::MAX);
    assert_eq!(length, 8);
    assert_eq!(escaped_length(codes, length), Ok(length));
    assert_eq!(escaped_length(codes, length - 1), Err(length));
    assert_eq!(escaped_length(codes, 1), Err(4));
    let letters = b"caf\xe9";
    assert_eq!(latin1_length(letters, 5), Ok(5));
    assert_eq!(latin1_length(letters, 4), Err(5));
    assert_eq!(nul_escaped_length("a\0", 4), Ok(4));
    assert_eq!(nul_escaped_length("a\0", 3), Err(4));
    assert_eq!(nul_escaped_length("ab", 2), Ok(2));
}

/// A character cut between two parts is UTF-8 once its rest comes; a
/// sequence a byte breaks is not, whatever follows. Oracle: the euro sign's
/// UTF-8, E2 82 AC, and 0xE9, which begins a three-byte sequence a space
/// cannot continue (Unicode 16.0, table 3-7).
#[test]
fn a_character_cut_between_parts_is_utf8_and_a_broken_one_is_not() {
    let mut cut = Utf8Check::new();
    cut.feed(b"5 \xe2\x82");
    cut.feed(b"\xac");
    assert!(cut.finish());
    let mut stray = Utf8Check::new();
    stray.feed(b"caf\xe9 ");
    stray.feed(b"ok");
    assert!(!stray.finish());
}

/// ISO 8859-1 holds Unicode's first 256 code points and no other: the
/// euro sign twice is two characters it cannot hold, asked once.
#[test]
fn the_characters_an_encoding_cannot_hold_are_counted_each_asked_once() {
    let asked = Cell::new(0_u32);
    let latin1 = |character: char| {
        asked.set(asked.get() + 1);
        u32::from(character) < 0x100
    };
    assert_eq!(unencodable("\u{20ac} und \u{20ac}, caf\u{e9}", latin1), 2);
    assert_eq!(asked.get(), 10, "each character asked once");
    assert_eq!(unencodable("plain", |_| true), 0);
}

/// VISCII writes a Vietnamese letter at 0x02, where ASCII has a control
/// code (RFC 1456's table): a control code is asked as any other
/// character, and counted wherever it stands.
#[test]
fn a_control_code_is_asked_as_some_encodings_write_letters_there() {
    let viscii = |character: char| character != '\u{2}';
    assert_eq!(unencodable("a\u{2}b\u{2}", viscii), 2);
}

/// Every offered encoding is judged by the model's tables or holds every
/// character, but the sets of many bytes a character and the two whose
/// letters iconv writes with a combining mark. Oracle: the encodings'
/// standards -- Windows-1252 has the euro sign at 0x80 and no snowman,
/// ISO 8859-1 no euro sign, VISCII a Vietnamese letter where ASCII has
/// 0x02 (RFC 1456), Windows-1255 shin with its shin dot as shin and the
/// dot (0xF9 0xD1), no single-byte set a character beyond the BMP.
#[test]
fn a_save_is_judged_by_the_tables_of_the_single_byte_sets() {
    let named = |charset: &str| find(charset).unwrap_or_else(|| panic!("{charset} not offered"));
    let unjudged: Vec<&str> = OFFERED
        .iter()
        .filter(|encoding| holds(encoding, 'a').is_none())
        .map(|encoding| encoding.charset)
        .collect();
    assert_eq!(
        unjudged,
        [
            "TCVN",
            "WINDOWS-1258",
            "EUC-JP",
            "EUC-JP-MS",
            "CP932",
            "ISO-2022-JP",
            "SHIFT_JIS",
            "GB2312",
            "GBK",
            "BIG5",
            "BIG5-HKSCS",
            "EUC-TW",
            "EUC-KR",
            "ISO-2022-KR",
            "JOHAB",
            "UHC",
        ]
    );
    let text = "5 \u{20ac}, \u{2603} und \u{1f600}";
    assert_eq!(unencodable_in(text, &WINDOWS_1252), Some(2));
    assert_eq!(unencodable_in(text, &named("ISO-8859-1")), Some(3));
    assert_eq!(unencodable_in(text, &UTF_8), Some(0));
    assert_eq!(unencodable_in(text, &named("SHIFT_JIS")), None);
    let viscii = named("VISCII");
    assert_eq!(holds(&viscii, '\u{2}'), Some(false));
    assert_eq!(holds(&viscii, '\u{1eb2}'), Some(true));
    assert_eq!(holds(&viscii, 'a'), Some(true));
    assert_eq!(holds(&WINDOWS_1252, '\u{ffff}'), Some(false));
    let hebrew = named("WINDOWS-1255");
    assert_eq!(
        holds(&hebrew, '\u{fb2a}'),
        Some(true),
        "shin with its dot, two bytes"
    );
    assert_eq!(holds(&hebrew, '\u{fb1e}'), Some(false));
    assert_eq!(
        unencodable_in("5 %", &named("IBM864")),
        Some(1),
        "IBM864 has U+066A at 0x25"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Bytes cut anywhere are UTF-8 throughout exactly where the standard
    /// library reads them whole as UTF-8.
    #[test]
    fn utf8_checked_in_parts_is_utf8_read_whole(
        bytes in prop::collection::vec(prop_oneof![
            any::<u8>(),
            Just(0xe2_u8),
            Just(0x82_u8),
            Just(0xac_u8),
        ], 0..64),
        cuts in prop::collection::vec(0_usize..64, 0..6),
    ) {
        let mut cuts: Vec<usize> = cuts.into_iter().map(|cut| cut.min(bytes.len())).collect();
        cuts.sort_unstable();
        let mut check = Utf8Check::new();
        let mut from = 0;
        for cut in cuts.into_iter().chain([bytes.len()]) {
            check.feed(&bytes[from..cut]);
            from = cut;
        }
        prop_assert_eq!(check.finish(), std::str::from_utf8(&bytes).is_ok());
    }

    /// ISO 8859-1 gives each byte the code point of its value (ISO/IEC
    /// 8859-1 with ISO 6429's control codes, Unicode's first 256), so its
    /// text written back byte by byte is the file's own.
    #[test]
    fn latin1_reads_each_byte_as_its_code_point(bytes in prop::collection::vec(any::<u8>(), 0..64)) {
        let text = latin1(&bytes);
        prop_assert_eq!(text.chars().count(), bytes.len());
        let back: Vec<u8> = text.chars().map(|character| u8::try_from(character).unwrap_or_else(|_| panic!("{character:?} past U+00FF"))).collect();
        prop_assert_eq!(back, bytes);
    }

    /// Text that is UTF-8 is shown as it is, a NUL but as its code.
    #[test]
    fn utf8_is_shown_unchanged(text in ".{0,32}") {
        prop_assert_eq!(escaped(text.as_bytes()), text.replace('\0', "\\00"));
    }

    /// Verifies: R12.7. Technique: property. Oracle: the texts built.
    ///
    /// The length a shown, a last-resort or a NUL-escaped text is counted
    /// to before it is built is the length of the text built, and any
    /// bound below it refuses it with a count past the bound by at most
    /// the widest byte's three.
    #[test]
    fn a_grown_text_is_counted_as_long_as_it_is_built(
        bytes in prop::collection::vec(any::<u8>(), 0..64),
        below in any::<prop::sample::Index>(),
    ) {
        let text = String::from_utf8_lossy(&bytes);
        let cases = [
            (escaped_length(&bytes, u64::MAX), escaped(&bytes).len(), escaped_length as fn(&[u8], u64) -> Result<u64, u64>, bytes.as_slice()),
            (latin1_length(&bytes, u64::MAX), latin1(&bytes).len(), latin1_length, bytes.as_slice()),
            (
                nul_escaped_length(&text, u64::MAX),
                nul_escaped(&text).map_or(text.len(), |shown| shown.len()),
                |input: &[u8], most| nul_escaped_length(std::str::from_utf8(input).unwrap_or_default(), most),
                text.as_bytes(),
            ),
        ];
        for (counted, built, count, input) in cases {
            let built = u64::try_from(built).unwrap_or(u64::MAX);
            prop_assert_eq!(counted, Ok(built));
            if built > 0 {
                let most = u64::try_from(below.index(usize::try_from(built).unwrap_or(usize::MAX))).unwrap_or(0);
                let refused = count(input, most);
                prop_assert!(matches!(refused, Err(past) if past > most && past <= most + 3), "{refused:?} at {most}");
            }
        }
    }
}
