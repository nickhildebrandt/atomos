// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! An entry's name as text: UTF-8 where its flag says so (APPNOTE 4.4.4,
//! bit 11) or Info-ZIP's Unicode Path field (0x7075) carries it; IBM code
//! page 437, as APPNOTE's appendix D has it, where a system of Microsoft's
//! or IBM's made it -- and where another did, the bytes it wrote, UTF-8
//! where they are: a UNIX writer, Info-ZIP's zip and macOS's among them,
//! writes its names as they are on its disk and flags none of them, and
//! Info-ZIP's unzip, libarchive and 7-Zip read them so.

use super::System;
use crate::code_page::cp437;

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
    if version != 1 || sum != atomos_checksum::IEEE.checksum(raw).to_le_bytes() {
        return None;
    }
    String::from_utf8(name.to_vec()).ok()
}

#[cfg(test)]
mod tests {
    use super::{System, decoded};

    /// A Unicode Path field for the header name `raw` holding `name`.
    fn field(version: u8, raw: &[u8], name: &str) -> Vec<u8> {
        let mut out = vec![version];
        out.extend(atomos_checksum::IEEE.checksum(raw).to_le_bytes());
        out.extend(name.as_bytes());
        out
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
