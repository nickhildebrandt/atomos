// SPDX-License-Identifier: GPL-3.0-or-later

//! A file's bytes as the Text Editor looks at them before it reads them
//! (`atomos-text-editor-model`'s `encoding`, roadmap M22.706; CONTRIBUTING.md
//! 7: every parser boundary; the Text Editor opens whatever a person names).
//! The first byte cuts the rest into parts, as a file read in slices is cut.
//! What is checked, and nothing more:
//!
//! - the first bytes are judged without a panic, a byte order mark naming a
//!   Unicode encoding, bytes with a NUL early and no such mark judged not
//!   text, and a file judged not text read in no way; a file without a mark
//!   read by the loader, the UTF-8 step, where it is UTF-8, else converted
//!   from the legacy set, the legacy step;
//! - the bytes checked part after part are UTF-8 exactly where the standard
//!   library reads them whole as UTF-8, however they are cut;
//! - bytes shown as UTF-8, each other byte and each NUL as its code, hold
//!   no NUL, are the bytes themselves where they are UTF-8 without a NUL,
//!   and otherwise hold every UTF-8 run of them in order.
//!
//! Checksums: none.

use atomos_text_editor_model::encoding::{
    Choice, HEAD, Reading, Sniffed, Step, Utf8Check, WINDOWS_1252, escaped, nul_escaped, reading,
    sniff,
};

/// One run.
fn exercise(data: &[u8]) {
    let Some((&cut, bytes)) = data.split_first() else {
        return;
    };
    let sniffed = sniff(bytes);
    let head = bytes.get(..HEAD).unwrap_or(bytes);
    if let Sniffed::NotText = sniffed {
        assert!(
            head.contains(&0),
            "bytes without a NUL early judged not text"
        );
        assert_eq!(reading(sniffed, false, WINDOWS_1252), None);
    }
    let mut check = Utf8Check::new();
    let step = usize::from(cut).max(1);
    for part in bytes.chunks(step) {
        check.feed(part);
    }
    let whole = std::str::from_utf8(bytes);
    assert_eq!(
        check.finish(),
        whole.is_ok(),
        "UTF-8 in parts is UTF-8 whole"
    );
    if let Sniffed::Unmarked = sniffed {
        let expected = if whole.is_ok() {
            Choice {
                reading: Reading::Loader,
                step: Step::Utf8,
            }
        } else {
            Choice {
                reading: Reading::Converted(WINDOWS_1252),
                step: Step::Legacy,
            }
        };
        assert_eq!(
            reading(sniffed, whole.is_ok(), WINDOWS_1252),
            Some(expected)
        );
    }
    let text = escaped(bytes);
    assert!(!text.contains('\0'), "a NUL is shown as its code");
    match whole {
        Ok(original) => assert_eq!(
            text,
            nul_escaped(original).unwrap_or_else(|| original.to_owned()),
            "UTF-8 is shown as it is"
        ),
        Err(_) => {
            let mut rest = text.as_str();
            for chunk in bytes.utf8_chunks() {
                let run = nul_escaped(chunk.valid()).unwrap_or_else(|| chunk.valid().to_owned());
                let at = rest
                    .find(&run)
                    .unwrap_or_else(|| panic!("a UTF-8 run of the bytes is not shown"));
                rest = &rest[at + run.len()..];
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
