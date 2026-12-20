// SPDX-License-Identifier: GPL-3.0-or-later

//! GLib's case mappings that upstream's search compares with: its case
//! folding (`g_utf8_casefold`, glib/guniprop.c), which folds both a search
//! and what it is searched in, and its upper case of one character
//! (`g_unichar_toupper`), which GtkSourceView's fuzzy match looks for
//! beside the character itself.
//!
//! GLib folds a character by the Unicode Character Database's
//! CaseFolding.txt where that file's common or full folding differs from
//! the character's lower case, and to its lower case otherwise; it upper-
//! cases a lower-case or title-case letter to the single character of its
//! simple upper case, and leaves every other character as it is. The
//! tables hold where GLib's answer is not Rust's: not `char::to_lowercase`
//! for the folding, and not `char::to_uppercase` where that is one
//! character, nor the character itself where it is more, for the upper
//! case. GLib folds a character CaseFolding.txt does not name to its lower
//! case, so a capital Cherokee letter folds to the small one and the small
//! one, by the file, to the capital: two that do not meet, as in GLib.
//!
//! The tables are GLib's own answers, Unicode 16.0's as GLib 2.84 of
//! Debian 13 gives them, set against Python 3.13's case mappings, generated
//! by this program with `fold` and with `upper`, and not edited by hand:
//!
//! ```text
//! python3 - fold <<'GENERATE'
//! import ctypes, sys
//! glib = ctypes.CDLL("libglib-2.0.so.0")
//! glib.g_utf8_casefold.restype = ctypes.c_void_p
//! glib.g_utf8_casefold.argtypes = [ctypes.c_char_p, ctypes.c_ssize_t]
//! glib.g_free.argtypes = [ctypes.c_void_p]
//! glib.g_unichar_toupper.restype = ctypes.c_uint32
//! glib.g_unichar_toupper.argtypes = [ctypes.c_uint32]
//! escaped = lambda text: "".join("\\u{%04X}" % ord(x) for x in text)
//! for code in range(1, 0x110000):
//!     if 0xD800 <= code <= 0xDFFF: continue
//!     character = chr(code)
//!     if sys.argv[1] == "fold":
//!         pointer = glib.g_utf8_casefold(character.encode(), -1)
//!         folded = ctypes.string_at(pointer).decode(); glib.g_free(pointer)
//!         if folded != character.lower():
//!             print("    ('%s', \"%s\")," % (escaped(character), escaped(folded)))
//!     else:
//!         upper = chr(glib.g_unichar_toupper(code))
//!         simple = character.upper() if len(character.upper()) == 1 else character
//!         if upper != simple:
//!             print("    ('%s', '%s')," % (escaped(character), escaped(upper)))
//! GENERATE
//! ```

/// The characters whose folding is not their lower case, in order, each
/// with its folding.
const FOLDINGS: &[(char, &str)] = &[
    ('\u{00B5}', "\u{03BC}"),
    ('\u{00DF}', "\u{0073}\u{0073}"),
    ('\u{0149}', "\u{02BC}\u{006E}"),
    ('\u{017F}', "\u{0073}"),
    ('\u{01F0}', "\u{006A}\u{030C}"),
    ('\u{0345}', "\u{03B9}"),
    ('\u{0390}', "\u{03B9}\u{0308}\u{0301}"),
    ('\u{03B0}', "\u{03C5}\u{0308}\u{0301}"),
    ('\u{03C2}', "\u{03C3}"),
    ('\u{03D0}', "\u{03B2}"),
    ('\u{03D1}', "\u{03B8}"),
    ('\u{03D5}', "\u{03C6}"),
    ('\u{03D6}', "\u{03C0}"),
    ('\u{03F0}', "\u{03BA}"),
    ('\u{03F1}', "\u{03C1}"),
    ('\u{03F5}', "\u{03B5}"),
    ('\u{0587}', "\u{0565}\u{0582}"),
    ('\u{13F8}', "\u{13F0}"),
    ('\u{13F9}', "\u{13F1}"),
    ('\u{13FA}', "\u{13F2}"),
    ('\u{13FB}', "\u{13F3}"),
    ('\u{13FC}', "\u{13F4}"),
    ('\u{13FD}', "\u{13F5}"),
    ('\u{1C80}', "\u{0432}"),
    ('\u{1C81}', "\u{0434}"),
    ('\u{1C82}', "\u{043E}"),
    ('\u{1C83}', "\u{0441}"),
    ('\u{1C84}', "\u{0442}"),
    ('\u{1C85}', "\u{0442}"),
    ('\u{1C86}', "\u{044A}"),
    ('\u{1C87}', "\u{0463}"),
    ('\u{1C88}', "\u{A64B}"),
    ('\u{1C89}', "\u{1C8A}"),
    ('\u{1E96}', "\u{0068}\u{0331}"),
    ('\u{1E97}', "\u{0074}\u{0308}"),
    ('\u{1E98}', "\u{0077}\u{030A}"),
    ('\u{1E99}', "\u{0079}\u{030A}"),
    ('\u{1E9A}', "\u{0061}\u{02BE}"),
    ('\u{1E9B}', "\u{1E61}"),
    ('\u{1E9E}', "\u{0073}\u{0073}"),
    ('\u{1F50}', "\u{03C5}\u{0313}"),
    ('\u{1F52}', "\u{03C5}\u{0313}\u{0300}"),
    ('\u{1F54}', "\u{03C5}\u{0313}\u{0301}"),
    ('\u{1F56}', "\u{03C5}\u{0313}\u{0342}"),
    ('\u{1F80}', "\u{1F00}\u{03B9}"),
    ('\u{1F81}', "\u{1F01}\u{03B9}"),
    ('\u{1F82}', "\u{1F02}\u{03B9}"),
    ('\u{1F83}', "\u{1F03}\u{03B9}"),
    ('\u{1F84}', "\u{1F04}\u{03B9}"),
    ('\u{1F85}', "\u{1F05}\u{03B9}"),
    ('\u{1F86}', "\u{1F06}\u{03B9}"),
    ('\u{1F87}', "\u{1F07}\u{03B9}"),
    ('\u{1F88}', "\u{1F00}\u{03B9}"),
    ('\u{1F89}', "\u{1F01}\u{03B9}"),
    ('\u{1F8A}', "\u{1F02}\u{03B9}"),
    ('\u{1F8B}', "\u{1F03}\u{03B9}"),
    ('\u{1F8C}', "\u{1F04}\u{03B9}"),
    ('\u{1F8D}', "\u{1F05}\u{03B9}"),
    ('\u{1F8E}', "\u{1F06}\u{03B9}"),
    ('\u{1F8F}', "\u{1F07}\u{03B9}"),
    ('\u{1F90}', "\u{1F20}\u{03B9}"),
    ('\u{1F91}', "\u{1F21}\u{03B9}"),
    ('\u{1F92}', "\u{1F22}\u{03B9}"),
    ('\u{1F93}', "\u{1F23}\u{03B9}"),
    ('\u{1F94}', "\u{1F24}\u{03B9}"),
    ('\u{1F95}', "\u{1F25}\u{03B9}"),
    ('\u{1F96}', "\u{1F26}\u{03B9}"),
    ('\u{1F97}', "\u{1F27}\u{03B9}"),
    ('\u{1F98}', "\u{1F20}\u{03B9}"),
    ('\u{1F99}', "\u{1F21}\u{03B9}"),
    ('\u{1F9A}', "\u{1F22}\u{03B9}"),
    ('\u{1F9B}', "\u{1F23}\u{03B9}"),
    ('\u{1F9C}', "\u{1F24}\u{03B9}"),
    ('\u{1F9D}', "\u{1F25}\u{03B9}"),
    ('\u{1F9E}', "\u{1F26}\u{03B9}"),
    ('\u{1F9F}', "\u{1F27}\u{03B9}"),
    ('\u{1FA0}', "\u{1F60}\u{03B9}"),
    ('\u{1FA1}', "\u{1F61}\u{03B9}"),
    ('\u{1FA2}', "\u{1F62}\u{03B9}"),
    ('\u{1FA3}', "\u{1F63}\u{03B9}"),
    ('\u{1FA4}', "\u{1F64}\u{03B9}"),
    ('\u{1FA5}', "\u{1F65}\u{03B9}"),
    ('\u{1FA6}', "\u{1F66}\u{03B9}"),
    ('\u{1FA7}', "\u{1F67}\u{03B9}"),
    ('\u{1FA8}', "\u{1F60}\u{03B9}"),
    ('\u{1FA9}', "\u{1F61}\u{03B9}"),
    ('\u{1FAA}', "\u{1F62}\u{03B9}"),
    ('\u{1FAB}', "\u{1F63}\u{03B9}"),
    ('\u{1FAC}', "\u{1F64}\u{03B9}"),
    ('\u{1FAD}', "\u{1F65}\u{03B9}"),
    ('\u{1FAE}', "\u{1F66}\u{03B9}"),
    ('\u{1FAF}', "\u{1F67}\u{03B9}"),
    ('\u{1FB2}', "\u{1F70}\u{03B9}"),
    ('\u{1FB3}', "\u{03B1}\u{03B9}"),
    ('\u{1FB4}', "\u{03AC}\u{03B9}"),
    ('\u{1FB6}', "\u{03B1}\u{0342}"),
    ('\u{1FB7}', "\u{03B1}\u{0342}\u{03B9}"),
    ('\u{1FBC}', "\u{03B1}\u{03B9}"),
    ('\u{1FBE}', "\u{03B9}"),
    ('\u{1FC2}', "\u{1F74}\u{03B9}"),
    ('\u{1FC3}', "\u{03B7}\u{03B9}"),
    ('\u{1FC4}', "\u{03AE}\u{03B9}"),
    ('\u{1FC6}', "\u{03B7}\u{0342}"),
    ('\u{1FC7}', "\u{03B7}\u{0342}\u{03B9}"),
    ('\u{1FCC}', "\u{03B7}\u{03B9}"),
    ('\u{1FD2}', "\u{03B9}\u{0308}\u{0300}"),
    ('\u{1FD3}', "\u{03B9}\u{0308}\u{0301}"),
    ('\u{1FD6}', "\u{03B9}\u{0342}"),
    ('\u{1FD7}', "\u{03B9}\u{0308}\u{0342}"),
    ('\u{1FE2}', "\u{03C5}\u{0308}\u{0300}"),
    ('\u{1FE3}', "\u{03C5}\u{0308}\u{0301}"),
    ('\u{1FE4}', "\u{03C1}\u{0313}"),
    ('\u{1FE6}', "\u{03C5}\u{0342}"),
    ('\u{1FE7}', "\u{03C5}\u{0308}\u{0342}"),
    ('\u{1FF2}', "\u{1F7C}\u{03B9}"),
    ('\u{1FF3}', "\u{03C9}\u{03B9}"),
    ('\u{1FF4}', "\u{03CE}\u{03B9}"),
    ('\u{1FF6}', "\u{03C9}\u{0342}"),
    ('\u{1FF7}', "\u{03C9}\u{0342}\u{03B9}"),
    ('\u{1FFC}', "\u{03C9}\u{03B9}"),
    ('\u{A7CB}', "\u{0264}"),
    ('\u{A7CC}', "\u{A7CD}"),
    ('\u{A7DA}', "\u{A7DB}"),
    ('\u{A7DC}', "\u{019B}"),
    ('\u{AB70}', "\u{13A0}"),
    ('\u{AB71}', "\u{13A1}"),
    ('\u{AB72}', "\u{13A2}"),
    ('\u{AB73}', "\u{13A3}"),
    ('\u{AB74}', "\u{13A4}"),
    ('\u{AB75}', "\u{13A5}"),
    ('\u{AB76}', "\u{13A6}"),
    ('\u{AB77}', "\u{13A7}"),
    ('\u{AB78}', "\u{13A8}"),
    ('\u{AB79}', "\u{13A9}"),
    ('\u{AB7A}', "\u{13AA}"),
    ('\u{AB7B}', "\u{13AB}"),
    ('\u{AB7C}', "\u{13AC}"),
    ('\u{AB7D}', "\u{13AD}"),
    ('\u{AB7E}', "\u{13AE}"),
    ('\u{AB7F}', "\u{13AF}"),
    ('\u{AB80}', "\u{13B0}"),
    ('\u{AB81}', "\u{13B1}"),
    ('\u{AB82}', "\u{13B2}"),
    ('\u{AB83}', "\u{13B3}"),
    ('\u{AB84}', "\u{13B4}"),
    ('\u{AB85}', "\u{13B5}"),
    ('\u{AB86}', "\u{13B6}"),
    ('\u{AB87}', "\u{13B7}"),
    ('\u{AB88}', "\u{13B8}"),
    ('\u{AB89}', "\u{13B9}"),
    ('\u{AB8A}', "\u{13BA}"),
    ('\u{AB8B}', "\u{13BB}"),
    ('\u{AB8C}', "\u{13BC}"),
    ('\u{AB8D}', "\u{13BD}"),
    ('\u{AB8E}', "\u{13BE}"),
    ('\u{AB8F}', "\u{13BF}"),
    ('\u{AB90}', "\u{13C0}"),
    ('\u{AB91}', "\u{13C1}"),
    ('\u{AB92}', "\u{13C2}"),
    ('\u{AB93}', "\u{13C3}"),
    ('\u{AB94}', "\u{13C4}"),
    ('\u{AB95}', "\u{13C5}"),
    ('\u{AB96}', "\u{13C6}"),
    ('\u{AB97}', "\u{13C7}"),
    ('\u{AB98}', "\u{13C8}"),
    ('\u{AB99}', "\u{13C9}"),
    ('\u{AB9A}', "\u{13CA}"),
    ('\u{AB9B}', "\u{13CB}"),
    ('\u{AB9C}', "\u{13CC}"),
    ('\u{AB9D}', "\u{13CD}"),
    ('\u{AB9E}', "\u{13CE}"),
    ('\u{AB9F}', "\u{13CF}"),
    ('\u{ABA0}', "\u{13D0}"),
    ('\u{ABA1}', "\u{13D1}"),
    ('\u{ABA2}', "\u{13D2}"),
    ('\u{ABA3}', "\u{13D3}"),
    ('\u{ABA4}', "\u{13D4}"),
    ('\u{ABA5}', "\u{13D5}"),
    ('\u{ABA6}', "\u{13D6}"),
    ('\u{ABA7}', "\u{13D7}"),
    ('\u{ABA8}', "\u{13D8}"),
    ('\u{ABA9}', "\u{13D9}"),
    ('\u{ABAA}', "\u{13DA}"),
    ('\u{ABAB}', "\u{13DB}"),
    ('\u{ABAC}', "\u{13DC}"),
    ('\u{ABAD}', "\u{13DD}"),
    ('\u{ABAE}', "\u{13DE}"),
    ('\u{ABAF}', "\u{13DF}"),
    ('\u{ABB0}', "\u{13E0}"),
    ('\u{ABB1}', "\u{13E1}"),
    ('\u{ABB2}', "\u{13E2}"),
    ('\u{ABB3}', "\u{13E3}"),
    ('\u{ABB4}', "\u{13E4}"),
    ('\u{ABB5}', "\u{13E5}"),
    ('\u{ABB6}', "\u{13E6}"),
    ('\u{ABB7}', "\u{13E7}"),
    ('\u{ABB8}', "\u{13E8}"),
    ('\u{ABB9}', "\u{13E9}"),
    ('\u{ABBA}', "\u{13EA}"),
    ('\u{ABBB}', "\u{13EB}"),
    ('\u{ABBC}', "\u{13EC}"),
    ('\u{ABBD}', "\u{13ED}"),
    ('\u{ABBE}', "\u{13EE}"),
    ('\u{ABBF}', "\u{13EF}"),
    ('\u{FB00}', "\u{0066}\u{0066}"),
    ('\u{FB01}', "\u{0066}\u{0069}"),
    ('\u{FB02}', "\u{0066}\u{006C}"),
    ('\u{FB03}', "\u{0066}\u{0066}\u{0069}"),
    ('\u{FB04}', "\u{0066}\u{0066}\u{006C}"),
    ('\u{FB05}', "\u{0073}\u{0074}"),
    ('\u{FB06}', "\u{0073}\u{0074}"),
    ('\u{FB13}', "\u{0574}\u{0576}"),
    ('\u{FB14}', "\u{0574}\u{0565}"),
    ('\u{FB15}', "\u{0574}\u{056B}"),
    ('\u{FB16}', "\u{057E}\u{0576}"),
    ('\u{FB17}', "\u{0574}\u{056D}"),
    ('\u{10D50}', "\u{10D70}"),
    ('\u{10D51}', "\u{10D71}"),
    ('\u{10D52}', "\u{10D72}"),
    ('\u{10D53}', "\u{10D73}"),
    ('\u{10D54}', "\u{10D74}"),
    ('\u{10D55}', "\u{10D75}"),
    ('\u{10D56}', "\u{10D76}"),
    ('\u{10D57}', "\u{10D77}"),
    ('\u{10D58}', "\u{10D78}"),
    ('\u{10D59}', "\u{10D79}"),
    ('\u{10D5A}', "\u{10D7A}"),
    ('\u{10D5B}', "\u{10D7B}"),
    ('\u{10D5C}', "\u{10D7C}"),
    ('\u{10D5D}', "\u{10D7D}"),
    ('\u{10D5E}', "\u{10D7E}"),
    ('\u{10D5F}', "\u{10D7F}"),
    ('\u{10D60}', "\u{10D80}"),
    ('\u{10D61}', "\u{10D81}"),
    ('\u{10D62}', "\u{10D82}"),
    ('\u{10D63}', "\u{10D83}"),
    ('\u{10D64}', "\u{10D84}"),
    ('\u{10D65}', "\u{10D85}"),
];

/// The characters whose upper case in GLib is not their single upper case
/// in Rust, or themselves where Rust's is more than one character, in
/// order, each with GLib's.
const UPPERS: &[(char, char)] = &[
    ('\u{019B}', '\u{A7DC}'),
    ('\u{0264}', '\u{A7CB}'),
    ('\u{0345}', '\u{0345}'),
    ('\u{1C8A}', '\u{1C89}'),
    ('\u{1F80}', '\u{1F88}'),
    ('\u{1F81}', '\u{1F89}'),
    ('\u{1F82}', '\u{1F8A}'),
    ('\u{1F83}', '\u{1F8B}'),
    ('\u{1F84}', '\u{1F8C}'),
    ('\u{1F85}', '\u{1F8D}'),
    ('\u{1F86}', '\u{1F8E}'),
    ('\u{1F87}', '\u{1F8F}'),
    ('\u{1F90}', '\u{1F98}'),
    ('\u{1F91}', '\u{1F99}'),
    ('\u{1F92}', '\u{1F9A}'),
    ('\u{1F93}', '\u{1F9B}'),
    ('\u{1F94}', '\u{1F9C}'),
    ('\u{1F95}', '\u{1F9D}'),
    ('\u{1F96}', '\u{1F9E}'),
    ('\u{1F97}', '\u{1F9F}'),
    ('\u{1FA0}', '\u{1FA8}'),
    ('\u{1FA1}', '\u{1FA9}'),
    ('\u{1FA2}', '\u{1FAA}'),
    ('\u{1FA3}', '\u{1FAB}'),
    ('\u{1FA4}', '\u{1FAC}'),
    ('\u{1FA5}', '\u{1FAD}'),
    ('\u{1FA6}', '\u{1FAE}'),
    ('\u{1FA7}', '\u{1FAF}'),
    ('\u{1FB3}', '\u{1FBC}'),
    ('\u{1FC3}', '\u{1FCC}'),
    ('\u{1FF3}', '\u{1FFC}'),
    ('\u{2170}', '\u{2170}'),
    ('\u{2171}', '\u{2171}'),
    ('\u{2172}', '\u{2172}'),
    ('\u{2173}', '\u{2173}'),
    ('\u{2174}', '\u{2174}'),
    ('\u{2175}', '\u{2175}'),
    ('\u{2176}', '\u{2176}'),
    ('\u{2177}', '\u{2177}'),
    ('\u{2178}', '\u{2178}'),
    ('\u{2179}', '\u{2179}'),
    ('\u{217A}', '\u{217A}'),
    ('\u{217B}', '\u{217B}'),
    ('\u{217C}', '\u{217C}'),
    ('\u{217D}', '\u{217D}'),
    ('\u{217E}', '\u{217E}'),
    ('\u{217F}', '\u{217F}'),
    ('\u{24D0}', '\u{24D0}'),
    ('\u{24D1}', '\u{24D1}'),
    ('\u{24D2}', '\u{24D2}'),
    ('\u{24D3}', '\u{24D3}'),
    ('\u{24D4}', '\u{24D4}'),
    ('\u{24D5}', '\u{24D5}'),
    ('\u{24D6}', '\u{24D6}'),
    ('\u{24D7}', '\u{24D7}'),
    ('\u{24D8}', '\u{24D8}'),
    ('\u{24D9}', '\u{24D9}'),
    ('\u{24DA}', '\u{24DA}'),
    ('\u{24DB}', '\u{24DB}'),
    ('\u{24DC}', '\u{24DC}'),
    ('\u{24DD}', '\u{24DD}'),
    ('\u{24DE}', '\u{24DE}'),
    ('\u{24DF}', '\u{24DF}'),
    ('\u{24E0}', '\u{24E0}'),
    ('\u{24E1}', '\u{24E1}'),
    ('\u{24E2}', '\u{24E2}'),
    ('\u{24E3}', '\u{24E3}'),
    ('\u{24E4}', '\u{24E4}'),
    ('\u{24E5}', '\u{24E5}'),
    ('\u{24E6}', '\u{24E6}'),
    ('\u{24E7}', '\u{24E7}'),
    ('\u{24E8}', '\u{24E8}'),
    ('\u{24E9}', '\u{24E9}'),
    ('\u{A7CD}', '\u{A7CC}'),
    ('\u{A7DB}', '\u{A7DA}'),
    ('\u{10D70}', '\u{10D50}'),
    ('\u{10D71}', '\u{10D51}'),
    ('\u{10D72}', '\u{10D52}'),
    ('\u{10D73}', '\u{10D53}'),
    ('\u{10D74}', '\u{10D54}'),
    ('\u{10D75}', '\u{10D55}'),
    ('\u{10D76}', '\u{10D56}'),
    ('\u{10D77}', '\u{10D57}'),
    ('\u{10D78}', '\u{10D58}'),
    ('\u{10D79}', '\u{10D59}'),
    ('\u{10D7A}', '\u{10D5A}'),
    ('\u{10D7B}', '\u{10D5B}'),
    ('\u{10D7C}', '\u{10D5C}'),
    ('\u{10D7D}', '\u{10D5D}'),
    ('\u{10D7E}', '\u{10D5E}'),
    ('\u{10D7F}', '\u{10D5F}'),
    ('\u{10D80}', '\u{10D60}'),
    ('\u{10D81}', '\u{10D61}'),
    ('\u{10D82}', '\u{10D62}'),
    ('\u{10D83}', '\u{10D63}'),
    ('\u{10D84}', '\u{10D64}'),
    ('\u{10D85}', '\u{10D65}'),
];

/// A text folded as `g_utf8_casefold` folds it.
pub(super) fn casefold(text: &str) -> String {
    let mut folded = String::with_capacity(text.len());
    for character in text.chars() {
        match FOLDINGS.binary_search_by_key(&character, |&(from, _)| from) {
            Ok(position) => folded.push_str(FOLDINGS[position].1),
            Err(_) => folded.extend(character.to_lowercase()),
        }
    }
    folded
}

/// A character's upper case as `g_unichar_toupper` gives it.
pub(super) fn upper(character: char) -> char {
    if let Ok(position) = UPPERS.binary_search_by_key(&character, |&(from, _)| from) {
        return UPPERS[position].1;
    }
    let mut uppers = character.to_uppercase();
    match (uppers.next(), uppers.next()) {
        (Some(single), None) => single,
        _ => character,
    }
}

#[cfg(test)]
mod tests {
    use super::{FOLDINGS, UPPERS, casefold, upper};

    #[test]
    fn the_tables_run_in_order() {
        for pair in FOLDINGS.windows(2) {
            assert!(
                pair[0].0 < pair[1].0,
                "{:?} stands before {:?}",
                pair[0].0,
                pair[1].0
            );
        }
        for pair in UPPERS.windows(2) {
            assert!(
                pair[0].0 < pair[1].0,
                "{:?} stands before {:?}",
                pair[0].0,
                pair[1].0
            );
        }
    }

    #[test]
    fn folding_follows_the_table_then_the_lower_case() {
        assert_eq!(casefold("Stra\u{DF}e"), "strasse");
        assert_eq!(
            casefold("\u{3A3}\u{391}\u{3A3} \u{3C2}"),
            "\u{3C3}\u{3B1}\u{3C3} \u{3C3}"
        );
        assert_eq!(casefold("\u{FB01}"), "fi");
        assert_eq!(casefold("\u{13A0}\u{AB70}"), "\u{AB70}\u{13A0}");
        assert_eq!(casefold("ABC"), "abc");
    }

    #[test]
    fn upper_case_is_one_character_as_glib_gives_it() {
        assert_eq!(upper('a'), 'A');
        assert_eq!(upper('\u{DF}'), '\u{DF}');
        assert_eq!(upper('\u{1F80}'), '\u{1F88}');
        assert_eq!(upper('\u{345}'), '\u{345}');
        assert_eq!(upper('1'), '1');
    }
}
