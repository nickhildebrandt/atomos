// SPDX-License-Identifier: Apache-2.0

//! The MO file a catalogue writes, read back as the C library reads it --
//! every key found by its hash table and by its sorted table -- and held
//! byte for byte to `msgfmt`'s, the oracle; and the MO reader held to the
//! files `msgfmt` wrote: the oracle's own, and every catalogue of the
//! desktop's toolkit as Debian 13 installs it, each read as the messages
//! it holds and written again byte for byte. GTK 4.18.6's own German
//! catalogue, its release's `po/de.po` (`tests/fixtures/translation/`), is
//! written and read back in every run, and held to `msgfmt` with the rest.
//!
//! The reader here, [`Mo`], is the test's own and independent of the
//! crate's [`atomos_gettext::mo::read`]: it is the oracle of the writer's
//! layout -- its hash table probed as `dcigettext.c` probes it -- which the
//! crate's reader, held to the writer, could not be.

use std::fmt::Write as _;

use atomos_gettext::{Catalogue, Entry, mo, read};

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

/// GTK 4.18.6's `po/de.po`, as the release writes every message of it; its
/// head says what was left out, and whence it comes.
const GTK_GERMAN: &str = include_str!("fixtures/translation/gtk-4.18.6-de.po");

fn catalogue(written: &str) -> Catalogue {
    read(written.as_bytes()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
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
        "the header and seven entries: not the fuzzy one, not the untranslated one"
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
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut cases = vec![
        GERMAN.to_owned(),
        GTK_GERMAN.to_owned(),
        "msgid \"\"\nmsgstr \"Language: x\\n\"\n".to_owned(),
    ];
    // The template's date, which msgfmt leaves out of the header: first,
    // between two fields, last without its line's end, as the words of
    // another field, which stay, and the header's one line.
    for header in [
        r#""POT-Creation-Date: 2025-04-02 01:44+0000\n" "Language: x\n""#,
        r#""Language: x\n" "POT-Creation-Date: 2025-04-02 01:44+0000\n" "X-A: 1\n""#,
        r#""Language: x\n" "POT-Creation-Date: 2025-04-02 01:44+0000""#,
        r#""X-Note: POT-Creation-Date: 2025\n""#,
        r#""POT-Creation-Date: 2025-04-02 01:44+0000\n""#,
    ] {
        let lines = header.replace("\" \"", "\"\n\"");
        cases.push(format!("msgid \"\"\nmsgstr \"\"\n{lines}\n"));
    }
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
        std::fs::write(&po, case).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let status = atomos_testkit::run::command("msgfmt")
            .arg("--output-file")
            .arg(&mo)
            .arg(&po)
            .status()
            .unwrap_or_else(|error| panic!("msgfmt: {}", atomos_error::said(&error)));
        assert!(status.success(), "msgfmt read case {index}");
        let theirs =
            std::fs::read(&mo).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // Read, msgfmt's file holds what msgfmt writes of the catalogue,
        // the first message that differs named.
        let read_back =
            mo::read(&theirs).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let written = as_written(&catalogue(case));
        let differs = read_back
            .entries
            .iter()
            .zip(&written.entries)
            .find(|(theirs, ours)| theirs != ours);
        assert_eq!(differs, None, "case {index}: msgfmt's message, then ours");
        assert_eq!(read_back, written, "case {index} read");
        assert_eq!(catalogue(case).mo(), theirs, "case {index}");
    }
}

/// The messages an MO file of `catalogue` holds, as `msgfmt` writes them:
/// the header, fuzzy or not, without its `POT-Creation-Date:` line, and
/// every other message that is not fuzzy and whose first form is said,
/// sorted by key, with no comments and no notes.
fn as_written(catalogue: &Catalogue) -> Catalogue {
    let mut entries: Vec<Entry> = catalogue
        .entries
        .iter()
        .filter(|message| {
            let header = message.identifier.is_empty() && message.context.is_none();
            (header || !message.fuzzy)
                && message
                    .translations
                    .first()
                    .is_some_and(|form| !form.is_empty())
        })
        .map(|message| {
            let header = message.identifier.is_empty() && message.context.is_none();
            let translations = if header {
                message
                    .translations
                    .iter()
                    .enumerate()
                    .map(|(form, text)| {
                        text.split_inclusive('\n')
                            .filter(|line| form > 0 || !line.starts_with("POT-Creation-Date:"))
                            .collect()
                    })
                    .collect()
            } else {
                message.translations.clone()
            };
            Entry {
                fuzzy: false,
                comments: Vec::new(),
                notes: Vec::new(),
                translations,
                ..message.clone()
            }
        })
        .collect();
    entries.sort_by_key(Entry::key);
    Catalogue { entries }
}

/// Verifies: R9.5. Technique: partition. Oracle: relation.
#[test]
fn a_catalogue_read_from_its_mo_file_is_the_messages_written() {
    // the reader is the writer's inverse, on the
    // catalogue every case above writes (oracle: what msgfmt writes of a
    // catalogue, `msgfmt.c`, as `as_written` states it).
    let german = catalogue(GERMAN);
    let read_back =
        mo::read(&german.mo()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(read_back, as_written(&german));
    let open = read_back
        .find(Some("verb"), "Open")
        .unwrap_or_else(|| panic!("the verb Open is read"));
    assert_eq!(open.translations, ["Offnen\u{2026}"]);
    let window = read_back
        .find(None, "%d window")
        .unwrap_or_else(|| panic!("%d window is read"));
    assert_eq!(window.plural.as_deref(), Some("%d windows"));
    assert_eq!(window.translations, ["%d Fenster", ""]);
    assert_eq!(read_back.find(None, "Edit"), None, "fuzzy, never written");
}

/// Verifies: R9.5. Technique: scenario. Oracle: reference.
#[test]
fn gtk_s_german_catalogue_reads_back_from_its_mo_file_as_its_po_writes_it() {
    // GTK 4.18.6's po/de.po (the oracle: the release's file): every message
    // written to an MO file and read back by the crate's reader is the one
    // the PO file holds, the file dialog's title and the key's name among
    // them, as the release translates them.
    let written = catalogue(GTK_GERMAN);
    let read_back =
        mo::read(&written.mo()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(read_back, as_written(&written));
    assert!(
        read_back.entries.len() > 900,
        "{} messages",
        read_back.entries.len()
    );
    for (context, identifier, translation) in [
        (None, "Pick a File", "Eine Datei w\u{e4}hlen"),
        (Some("keyboard label"), "Ctrl", "Strg"),
    ] {
        let po = written
            .find(context, identifier)
            .unwrap_or_else(|| panic!("{identifier} in the PO file"));
        let mo = read_back
            .find(context, identifier)
            .unwrap_or_else(|| panic!("{identifier} in the MO file"));
        assert_eq!(mo.translations, po.translations, "{identifier}");
        assert_eq!(mo.translations, [translation], "{identifier}");
    }
    // Every message found in place by the run-time lookup, its whole
    // translation, as the whole file reads it.
    let lookup = mo::Lookup::new(written.mo())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for entry in &read_back.entries {
        assert_eq!(
            lookup.translation(entry.context.as_deref(), &entry.identifier),
            Some(entry.translations.join("\0").as_str()),
            "{:?}",
            entry.key()
        );
    }
}

/// The gettext domains of the desktop's toolkit whose catalogues Debian 13
/// installs: GTK's, libadwaita's, GLib's, GtkSourceView's and libgweather's
/// two, of the packages `ci/oracles/packages` pins for them.
const TOOLKIT_DOMAINS: [&str; 6] = [
    "gtk40",
    "libadwaita",
    "glib20",
    "gtksourceview-5",
    "libgweather-4.0",
    "libgweather-4.0-locations",
];

/// Where the oracles' pinned root, Debian's packages as an image installs
/// them, which the mechanism stage lays out and names (decision 0077), has
/// its catalogues -- each domain's German one there, or a failure that
/// names the file missing.
fn pinned_catalogues() -> std::path::PathBuf {
    let root = std::env::var_os(atomos_testkit::oracle::ENVIRONMENT)
        .map(std::path::PathBuf::from)
        .filter(|root| root.join("usr").is_dir())
        .unwrap_or_else(|| {
            panic!(
                "{} names no root laid out: run `cargo xtask build oracles` and name what it \
                 answers",
                atomos_testkit::oracle::ENVIRONMENT
            )
        });
    let locale = root.join("usr/share/locale");
    for domain in TOOLKIT_DOMAINS {
        let german = locale.join(format!("de/LC_MESSAGES/{domain}.mo"));
        assert!(
            german.is_file(),
            "{} is not in the pinned root: name its package in ci/oracles/packages",
            german.display()
        );
    }
    locale
}

/// Verifies: R9.5. Technique: exhaustive. Oracle: reference.
#[test]
#[ignore = "an oracle: needs Debian 13's catalogues, pinned, and the mechanism stage runs it"]
fn debian_s_catalogues_are_read_and_written_again_byte_for_byte() {
    // every MO file msgfmt wrote of the toolkit's
    // catalogues, in every language Debian installs, is read as the
    // messages it holds (oracle: msgfmt's file). A file of revision 0 is
    // written again as the same bytes: that the writer is msgfmt's is held
    // above, so a message the reader left out, misread or invented would
    // change them. One of minor revision 1 -- GTK's calendar's digits,
    // `%Id` -- is written out as the C library writes it, and written
    // again, at revision 0, it reads as the same messages.
    let locale = pinned_catalogues();
    let mut files = 0;
    let mut dependent = 0;
    for language in
        std::fs::read_dir(&locale).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    {
        let language = language.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for domain in TOOLKIT_DOMAINS {
            let path = language.path().join(format!("LC_MESSAGES/{domain}.mo"));
            let Ok(theirs) = std::fs::read(&path) else {
                continue;
            };
            let read_back = mo::read(&theirs).unwrap_or_else(|error| {
                panic!("{}: {}", path.display(), atomos_error::said(&error))
            });
            if theirs[4..8] == [0, 0, 0, 0] {
                assert!(
                    read_back.mo() == theirs,
                    "{} is not written again as msgfmt wrote it",
                    path.display()
                );
            } else {
                // Written again, at revision 0, the same messages.
                assert_eq!(
                    mo::read(&read_back.mo()).as_ref(),
                    Ok(&read_back),
                    "{} written again",
                    path.display()
                );
                dependent += 1;
            }
            files += 1;
        }
    }
    println!("{files} catalogues read, {dependent} of them with system-dependent strings");
    // Each domain in some ninety languages: GTK's alone in more than a
    // hundred (gtk 4.18.6's po/).
    assert!(files > 400, "{files} catalogues were read");
    let german = std::fs::read(locale.join("de/LC_MESSAGES/gtk40.mo"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let read_back =
        mo::read(&german).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let title = read_back
        .find(None, "Pick a File")
        .unwrap_or_else(|| panic!("GTK's file dialog's title"));
    // GTK 4.18.6's po/de.po.
    assert_eq!(title.translations, ["Eine Datei w\u{e4}hlen"]);
}
