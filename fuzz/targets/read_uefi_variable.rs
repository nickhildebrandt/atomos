// SPDX-License-Identifier: Apache-2.0

//! A firmware's variable as efivarfs reads it out (§7: every parser
//! boundary), by the one reader every program of atomos reads one with,
//! `atomos_uefi_variables::Value::read`: four bytes of attributes, then
//! the data -- read or refused, never a panic; a file shorter than the
//! attributes refused, an empty one no variable, and what is read written
//! again as the very bytes; its text, its texts and its switch, each what
//! its data holds. And the input as a variable's name: a name read is the
//! very text, and the number of a boot entry named again as the same.
//!
//! Checksums: none.

use atomos_uefi_identifiers::Name;
use atomos_uefi_variables::Value;

/// One run: the input read as a variable's file, and as its name.
fn exercise(data: &[u8]) {
    match Value::read(data) {
        Err(truncated) => assert!((1..4).contains(&data.len()) && truncated.0 == data.len()),
        Ok(None) => assert!(data.is_empty(), "{data:?}"),
        Ok(Some(value)) => {
            assert_eq!(value.bytes(), data);
            let text = value.text();
            if let Some(text) = &text {
                assert!(!text.contains('\0'));
                let written = Value::text_of(value.attributes(), text);
                assert_eq!(written.text().as_ref(), Some(text));
            }
            if let Some(texts) = value.texts() {
                let first = texts.first().map_or("", String::as_str);
                assert_eq!(text.as_deref(), Some(first));
            }
            if let Some(on) = value.switch() {
                assert_eq!(value.data(), [u8::from(on)]);
            }
        }
    }
    if let Ok(text) = std::str::from_utf8(data) {
        if let Some(name) = Name::new(text) {
            assert_eq!(name.as_str(), text);
        }
        if let Some(number) = Name::boot_entry_number(text) {
            assert_eq!(Name::boot_entry(number).as_str(), text);
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
