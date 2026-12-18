// SPDX-License-Identifier: Apache-2.0

//! The MO file a catalogue writes, read back as the C library reads it --
//! every key found by its hash table and by its sorted table -- and held
//! byte for byte to `msgfmt`'s, the oracle.

use std::fmt::Write as _;
use std::process::Command;

use atomos_gettext::{Catalogue, read};

const GERMAN: &str = r#"msgid ""
msgstr ""
"Project-Id-Version: test\n"
"Language: de\n"
"Content-Type: text/plain; charset=UTF-8\n"
"Plural-Forms: nplurals=2; plural=(n != 1);\n"

msgid "File"
msgstr "Datei"

#, fuzzy
msgid "Edit"
msgstr "Bearbeiten"

msgid "View"
msgstr ""

msgctxt "verb"
msgid "Open"
msgstr "Offnen…"

msgctxt "adjective"
msgid "Open"
msgstr "Offen"

msgid "%d file"
msgid_plural "%d files"
msgstr[0] "%d Datei"
msgstr[1] "%d Dateien"

msgid "%d window"
msgid_plural "%d windows"
msgstr[0] "%d Fenster"
msgstr[1] ""

msgid "Zebra"
msgstr "Zebra"

msgid "Apple"
msgstr "Apfel"
"#;

fn catalogue(written: &str) -> Catalogue {
    read(written.as_bytes()).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
}

/// An MO file, read as `dcigettext.c` reads one.
struct Mo<'a> {
    file: &'a [u8],
}

impl Mo<'_> {
    fn word(&self, at: usize) -> usize {
        let bytes: [u8; 4] = self.file[at..at + 4]
            .try_into()
            .unwrap_or_else(|_| panic!("a word at {at}"));
        usize::try_from(u32::from_le_bytes(bytes)).unwrap_or_else(|_| panic!("a word fits"))
    }

    fn string(&self, table: usize, index: usize) -> &[u8] {
        let length = self.word(table + index * 8);
        let offset = self.word(table + index * 8 + 4);
        assert_eq!(
            self.file[offset + length],
            0,
            "every string is closed by NUL"
        );
        &self.file[offset..offset + length]
    }

    fn count(&self) -> usize {
        self.word(8)
    }

    /// The translation of `key`, found by the hash table as the C library
    /// finds it, probing with the same step.
    fn hashed(&self, key: &[u8]) -> Option<&[u8]> {
        let size = self.word(20);
        let table = self.word(24);
        let hash = hashpjw(key);
        let mut slot = hash % size;
        let step = 1 + hash % (size - 2);
        loop {
            let number = self.word(table + slot * 4);
            if number == 0 {
                return None;
            }
            let original = self.string(self.word(12), number - 1);
            let found = original.split(|byte| *byte == 0).next().unwrap_or_default();
            if found == key {
                return Some(self.string(self.word(16), number - 1));
            }
            slot = if slot >= size - step {
                slot - (size - step)
            } else {
                slot + step
            };
        }
    }

    /// The translation of `key`, found by bisecting the sorted originals,
    /// as the C library does where a file has no hash table.
    fn bisected(&self, key: &[u8]) -> Option<&[u8]> {
        let originals = self.word(12);
        let (mut low, mut high) = (0, self.count());
        while low < high {
            let middle = low.midpoint(high);
            let original = self.string(originals, middle);
            let found = original.split(|byte| *byte == 0).next().unwrap_or_default();
            match key.cmp(found) {
                std::cmp::Ordering::Less => high = middle,
                std::cmp::Ordering::Greater => low = middle + 1,
                std::cmp::Ordering::Equal => return Some(self.string(self.word(16), middle)),
            }
        }
        None
    }
}

/// `hash-string.c`, independently of the crate's.
fn hashpjw(key: &[u8]) -> usize {
    let mut value: u64 = 0;
    for byte in key {
        value = (value << 4).wrapping_add(u64::from(*byte));
        let high = value & 0xf000_0000;
        if high != 0 {
            value ^= high >> 24;
            value ^= high;
        }
    }
    usize::try_from(value % (1 << 32)).unwrap_or_else(|_| panic!("a word fits"))
}

#[test]
fn every_translated_message_is_found_by_its_hash_and_its_order() {
    let file = catalogue(GERMAN).mo();
    let mo = Mo { file: &file };
    assert_eq!(mo.word(0), 0x9504_12de);
    assert_eq!(
        mo.word(4),
        0,
        "revision nought: no system-dependent strings"
    );
    assert_eq!(
        mo.count(),
        8,
        "the header and seven messages: not the fuzzy one, not the untranslated one"
    );
    for (key, translation) in [
        ("File", "Datei"),
        ("verb\u{4}Open", "Offnen…"),
        ("adjective\u{4}Open", "Offen"),
        ("%d file", "%d Datei\0%d Dateien"),
        ("%d window", "%d Fenster\0"),
        ("Zebra", "Zebra"),
        ("Apple", "Apfel"),
    ] {
        assert_eq!(
            mo.hashed(key.as_bytes()),
            Some(translation.as_bytes()),
            "{key} by its hash"
        );
        assert_eq!(
            mo.bisected(key.as_bytes()),
            Some(translation.as_bytes()),
            "{key} by its order"
        );
    }
    for absent in ["Edit", "View", "Open", "Banana"] {
        assert_eq!(mo.hashed(absent.as_bytes()), None, "{absent} by its hash");
        assert_eq!(
            mo.bisected(absent.as_bytes()),
            None,
            "{absent} by its order"
        );
    }
    let header = mo
        .hashed(b"")
        .unwrap_or_else(|| panic!("the header is written"));
    assert!(header.starts_with(b"Project-Id-Version: test\n"));
    let first = mo.string(mo.word(12), 1);
    assert_eq!(
        first, b"%d file\0%d files",
        "a plural original carries its plural form after NUL"
    );
}

#[test]
fn an_empty_catalogue_is_a_file_with_an_empty_hash_table() {
    let file = Catalogue::default().mo();
    let mo = Mo { file: &file };
    assert_eq!(mo.count(), 0);
    assert_eq!(mo.word(20), 3);
    assert_eq!(file.len(), 28 + 3 * 4);
    assert_eq!(mo.hashed(b"File"), None);
}

#[test]
fn a_fuzzy_header_is_written_as_msgfmt_writes_it() {
    let file = catalogue(
        "#, fuzzy\nmsgid \"\"\nmsgstr \"Language: de\\n\"\n\nmsgid \"A\"\nmsgstr \"B\"\n",
    )
    .mo();
    let mo = Mo { file: &file };
    assert_eq!(mo.count(), 2);
    assert_eq!(mo.hashed(b""), Some(b"Language: de\n".as_slice()));
}

#[test]
fn many_messages_collide_and_are_still_found() {
    let mut written = String::from("msgid \"\"\nmsgstr \"Language: de\\n\"\n");
    for number in 0..500 {
        let _ = write!(
            written,
            "\nmsgid \"message {number}\"\nmsgstr \"Meldung {number}\"\n"
        );
    }
    let file = catalogue(&written).mo();
    let mo = Mo { file: &file };
    assert_eq!(mo.count(), 501);
    for number in 0..500 {
        let key = format!("message {number}");
        let translation = format!("Meldung {number}");
        assert_eq!(mo.hashed(key.as_bytes()), Some(translation.as_bytes()));
    }
}

#[test]
#[ignore = "an oracle: needs msgfmt, and the mechanism stage runs it"]
fn the_mo_file_is_msgfmt_s_byte_for_byte() {
    let directory = tempfile::Builder::new()
        .prefix("gettext-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let mut cases = vec![
        GERMAN.to_owned(),
        "msgid \"\"\nmsgstr \"Language: x\\n\"\n".to_owned(),
    ];
    let mut many =
        String::from("msgid \"\"\nmsgstr \"Content-Type: text/plain; charset=UTF-8\\n\"\n");
    for number in 0..300 {
        let _ = write!(
            many,
            "\nmsgctxt \"c{}\"\nmsgid \"m {number}\"\nmsgstr \"t {number}\"\n",
            number % 7
        );
    }
    cases.push(many);
    for (index, case) in cases.iter().enumerate() {
        let po = directory.path().join(format!("{index}.po"));
        let mo = directory.path().join(format!("{index}.mo"));
        std::fs::write(&po, case)
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        let status = Command::new("msgfmt")
            .arg("--output-file")
            .arg(&mo)
            .arg(&po)
            .status()
            .unwrap_or_else(|error| panic!("msgfmt: {}", atomos_journal::said(&error)));
        assert!(status.success(), "msgfmt read case {index}");
        let theirs =
            std::fs::read(&mo).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        assert_eq!(catalogue(case).mo(), theirs, "case {index}");
    }
}
