// SPDX-License-Identifier: Apache-2.0

//! An entry's name as text: UTF-8 where its flag says so (APPNOTE 4.4.4,
//! bit 11) or Info-ZIP's Unicode Path field (0x7075) carries it; IBM code
//! page 437, as APPNOTE's appendix D has it, where a system of Microsoft's
//! or IBM's made it -- and where another did, the bytes it wrote, UTF-8
//! where they are: a UNIX writer, Info-ZIP's zip and macOS's among them,
//! writes its names as they are on its disk and flags none of them, and
//! Info-ZIP's unzip, libarchive and 7-Zip read them so.

use super::System;

/// The characters of code page 437's upper half, 0x80 to 0xff: IBM's table,
/// as `iconv -f CP437` has it.
const UPPER: [char; 128] = [
    '\u{c7}', '\u{fc}', '\u{e9}', '\u{e2}', '\u{e4}', '\u{e0}', '\u{e5}', '\u{e7}', '\u{ea}',
    '\u{eb}', '\u{e8}', '\u{ef}', '\u{ee}', '\u{ec}', '\u{c4}', '\u{c5}', '\u{c9}', '\u{e6}',
    '\u{c6}', '\u{f4}', '\u{f6}', '\u{f2}', '\u{fb}', '\u{f9}', '\u{ff}', '\u{d6}', '\u{dc}',
    '\u{a2}', '\u{a3}', '\u{a5}', '\u{20a7}', '\u{192}', '\u{e1}', '\u{ed}', '\u{f3}', '\u{fa}',
    '\u{f1}', '\u{d1}', '\u{aa}', '\u{ba}', '\u{bf}', '\u{2310}', '\u{ac}', '\u{bd}', '\u{bc}',
    '\u{a1}', '\u{ab}', '\u{bb}', '\u{2591}', '\u{2592}', '\u{2593}', '\u{2502}', '\u{2524}',
    '\u{2561}', '\u{2562}', '\u{2556}', '\u{2555}', '\u{2563}', '\u{2551}', '\u{2557}', '\u{255d}',
    '\u{255c}', '\u{255b}', '\u{2510}', '\u{2514}', '\u{2534}', '\u{252c}', '\u{251c}', '\u{2500}',
    '\u{253c}', '\u{255e}', '\u{255f}', '\u{255a}', '\u{2554}', '\u{2569}', '\u{2566}', '\u{2560}',
    '\u{2550}', '\u{256c}', '\u{2567}', '\u{2568}', '\u{2564}', '\u{2565}', '\u{2559}', '\u{2558}',
    '\u{2552}', '\u{2553}', '\u{256b}', '\u{256a}', '\u{2518}', '\u{250c}', '\u{2588}', '\u{2584}',
    '\u{258c}', '\u{2590}', '\u{2580}', '\u{3b1}', '\u{df}', '\u{393}', '\u{3c0}', '\u{3a3}',
    '\u{3c3}', '\u{b5}', '\u{3c4}', '\u{3a6}', '\u{398}', '\u{3a9}', '\u{3b4}', '\u{221e}',
    '\u{3c6}', '\u{3b5}', '\u{2229}', '\u{2261}', '\u{b1}', '\u{2265}', '\u{2264}', '\u{2320}',
    '\u{2321}', '\u{f7}', '\u{2248}', '\u{b0}', '\u{2219}', '\u{b7}', '\u{221a}', '\u{207f}',
    '\u{b2}', '\u{25a0}', '\u{a0}',
];

/// `bytes` read as code page 437: its lower half is ASCII.
pub(crate) fn cp437(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| match byte.checked_sub(0x80) {
            None => char::from(*byte),
            Some(upper) => UPPER[usize::from(upper)],
        })
        .collect()
}

/// The name of an entry `system` made whose header says `raw`, flagged
/// UTF-8 where `utf8` is, with the Unicode Path field's data where it has
/// one: that field counts only where it is version 1 and its CRC-32 is
/// that of the header's name, as Info-ZIP's unzip takes it -- a name
/// changed since by a tool that knows no such field is the name.
pub(crate) fn decoded(raw: &[u8], utf8: bool, unicode: Option<&[u8]>, system: System) -> String {
    if let Some(text) = unicode.and_then(|field| unicode_path(raw, field)) {
        return text;
    }
    match std::str::from_utf8(raw) {
        Ok(text) if utf8 || raw.is_ascii() || !system.parts_with_backslashes() => text.to_owned(),
        _ => cp437(raw),
    }
}

/// The name a Unicode Path field gives a header's `raw` name, where it is
/// one that counts.
fn unicode_path(raw: &[u8], field: &[u8]) -> Option<String> {
    let (&version, rest) = field.split_first()?;
    let (sum, name) = rest.split_at_checked(4)?;
    let mut crc = flate2::Crc::new();
    crc.update(raw);
    if version != 1 || sum != crc.sum().to_le_bytes() {
        return None;
    }
    String::from_utf8(name.to_vec()).ok()
}

#[cfg(test)]
mod tests {
    use super::{System, cp437, decoded};

    /// A Unicode Path field for the header name `raw` holding `name`.
    fn field(version: u8, raw: &[u8], name: &str) -> Vec<u8> {
        let mut crc = flate2::Crc::new();
        crc.update(raw);
        let mut out = vec![version];
        out.extend(crc.sum().to_le_bytes());
        out.extend(name.as_bytes());
        out
    }

    #[test]
    fn code_page_437_s_upper_half_is_ibm_s() {
        assert_eq!(cp437(b"caf\x82"), "caf\u{e9}");
        assert_eq!(
            cp437(b"\x80\x9e\xb0\xe0\xff"),
            "\u{c7}\u{20a7}\u{2591}\u{3b1}\u{a0}"
        );
        assert_eq!(cp437(b"plain/ascii.txt"), "plain/ascii.txt");
    }

    #[test]
    fn a_name_is_utf_8_where_flagged_and_code_page_437_otherwise() {
        let cafe = "caf\u{e9}".as_bytes();
        assert_eq!(decoded(cafe, true, None, System::Dos), "caf\u{e9}");
        // The same bytes unflagged, from MS-DOS, are two characters of code
        // page 437; from UNIX, what it wrote.
        for system in [System::Dos, System::Os2, System::WindowsNtfs, System::Vfat] {
            assert_eq!(decoded(cafe, false, None, system), "caf\u{251c}\u{2310}");
        }
        for system in [System::Unix, System::Other(19)] {
            assert_eq!(decoded(cafe, false, None, system), "caf\u{e9}");
        }
        // No UTF-8, flagged or from UNIX: read as the code page all the
        // same.
        assert_eq!(decoded(b"caf\x82", true, None, System::Dos), "caf\u{e9}");
        assert_eq!(decoded(b"caf\x82", false, None, System::Unix), "caf\u{e9}");
    }

    #[test]
    fn the_unicode_path_field_counts_only_where_it_matches_the_header_s_name() {
        let raw = b"caf\x82";
        assert_eq!(
            decoded(raw, false, Some(&field(1, raw, "Caf\u{e9}")), System::Dos),
            "Caf\u{e9}"
        );
        for stale in [
            field(1, b"other", "Caf\u{e9}"),
            field(2, raw, "Caf\u{e9}"),
            vec![1, 0, 0],
            Vec::new(),
        ] {
            assert_eq!(decoded(raw, false, Some(&stale), System::Dos), "caf\u{e9}");
        }
        let mut invalid = field(1, raw, "");
        invalid.push(0xff);
        assert_eq!(
            decoded(raw, false, Some(&invalid), System::Dos),
            "caf\u{e9}"
        );
    }
}
