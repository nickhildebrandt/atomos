// SPDX-License-Identifier: MIT OR Apache-2.0

//! The MO file a catalogue writes, read back as the C library reads it --
//! every key found by its hash table and by its sorted table -- and held
//! byte for byte to `msgfmt`'s, the oracle; and the MO reader held to the
//! files `msgfmt` wrote: the oracle's own, and every catalogue of the
//! desktop's toolkit as Debian 13 installs it, each read as the messages
//! it holds and written again byte for byte. A German catalogue of over a
//! thousand messages in every form a PO file writes, which the test writes
//! itself ([`settings_in_german`]), is written and read back in every run,
//! and held to `msgfmt` with the rest.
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

/// The panels of a made-up settings app, each one's English name and its
/// German one, of which [`settings_in_german`] makes its messages.
const PANELS: &[(&str, &str)] = &[
    ("Network", "Netzwerk"),
    ("Wi-Fi", "WLAN"),
    ("Mobile Network", "Mobilfunknetz"),
    ("VPN", "VPN"),
    ("Proxy", "Proxy"),
    ("Bluetooth", "Bluetooth"),
    ("Displays", "Bildschirme"),
    ("Night Light", "Nachtlicht"),
    ("Sound", "Klang"),
    ("Volume", "Lautst\u{e4}rke"),
    ("Speakers", "Lautsprecher"),
    ("Headphones", "Kopfh\u{f6}rer"),
    ("Microphone", "Mikrofon"),
    ("Power", "Energie"),
    ("Battery", "Akku"),
    ("Keyboard", "Tastatur"),
    ("Keyboard Shortcuts", "Tastenkombinationen"),
    ("Input Sources", "Eingabequellen"),
    ("Mouse", "Maus"),
    ("Touchpad", "Touchpad"),
    ("Gestures", "Gesten"),
    ("Graphics Tablets", "Grafiktabletts"),
    ("Printers", "Drucker"),
    ("Removable Media", "Wechselmedien"),
    ("Notifications", "Benachrichtigungen"),
    ("Search Locations", "Suchorte"),
    ("Apps", "Anwendungen"),
    ("Default Apps", "Standardanwendungen"),
    ("Startup", "Systemstart"),
    ("Multitasking", "Multitasking"),
    ("Workspaces", "Arbeitsfl\u{e4}chen"),
    ("Appearance", "Erscheinungsbild"),
    ("Background", "Hintergrund"),
    ("Fonts", "Schriften"),
    ("Text Size", "Textgr\u{f6}\u{df}e"),
    ("Colours", "Farben"),
    ("Accessibility", "Barrierefreiheit"),
    ("Privacy", "Datenschutz"),
    ("Location", "Standort"),
    ("Camera", "Kamera"),
    ("Screen Lock", "Bildschirmsperre"),
    ("Passwords", "Passw\u{f6}rter"),
    ("Encryption", "Verschl\u{fc}sselung"),
    ("Firewall", "Firewall"),
    ("Accounts", "Konten"),
    ("Users", "Benutzer"),
    ("Sharing", "Freigabe"),
    ("Date & Time", "Datum & Uhrzeit"),
    ("Region & Language", "Region & Sprache"),
    ("Storage", "Speicher"),
    ("Backups", "Sicherungen"),
    ("Updates", "Aktualisierungen"),
];

/// A German catalogue of a made-up settings app, in atomos's own words,
/// written as a translator's tools write one: a full header under the
/// translators' comments, six messages of the app's own, and of every
/// panel of [`PANELS`] 26 messages and two obsolete ones (`#~`). They are
/// in a context and without, counted, with a mnemonic and an ellipsis,
/// continued over several lines, with every escape a translator writes
/// and with letters beyond ASCII, under translators' and extracted
/// comments, references and flags; and untranslated, a plural with an
/// empty form, and fuzzy under its previous identifier. Of them, `msgfmt`
/// writes the header, five of the app's messages and 23 of each panel's
/// into an MO file.
fn settings_in_german() -> String {
    let mut text = String::from(
        "# German translation of the settings app of atomos's tests.\n\
         # Written by tests/mo.rs, in atomos's own words.\n\
         #\n\
         msgid \"\"\n\
         msgstr \"\"\n\
         \"Project-Id-Version: settings 1.0\\n\"\n\
         \"POT-Creation-Date: 2026-12-31 20:45+0100\\n\"\n\
         \"PO-Revision-Date: 2026-12-31 21:00+0100\\n\"\n\
         \"Last-Translator: the atomos translators\\n\"\n\
         \"Language-Team: German\\n\"\n\
         \"Language: de\\n\"\n\
         \"MIME-Version: 1.0\\n\"\n\
         \"Content-Type: text/plain; charset=UTF-8\\n\"\n\
         \"Content-Transfer-Encoding: 8bit\\n\"\n\
         \"Plural-Forms: nplurals=2; plural=(n != 1);\\n\"\n\
         \n\
         #. Translators: the window's title.\n\
         #: src/window.rs:12\n\
         msgid \"Settings\"\n\
         msgstr \"Einstellungen\"\n\
         \n\
         #: src/window.rs:30 src/shortcuts.rs:8\n\
         msgid \"Open Settings\"\n\
         msgstr \"Einstellungen \u{f6}ffnen\"\n\
         \n\
         #: src/shortcuts.rs:9\n\
         msgctxt \"shortcut\"\n\
         msgid \"Open Settings\"\n\
         msgstr \"Einstellungen anzeigen\"\n\
         \n\
         #: src/window.rs:44\n\
         msgctxt \"button\"\n\
         msgid \"_Open\"\n\
         msgstr \"\u{d6}_ffnen\"\n\
         \n\
         #: src/window.rs:52\n\
         #, c-format\n\
         msgid \"%d device\"\n\
         msgid_plural \"%d devices\"\n\
         msgstr[0] \"%d Ger\u{e4}t\"\n\
         msgstr[1] \"%d Ger\u{e4}te\"\n\
         \n\
         #, fuzzy\n\
         #| msgid \"Quit\"\n\
         msgid \"Quit Settings\"\n\
         msgstr \"Einstellungen beenden\"\n",
    );
    for (english, german) in PANELS {
        let file = english
            .split(|character: char| !character.is_ascii_alphanumeric())
            .filter(|word| !word.is_empty())
            .map(str::to_ascii_lowercase)
            .collect::<Vec<_>>()
            .join("_");
        named(&mut text, english, german, &file);
        counted_and_formatted(&mut text, english, german, &file);
        long_and_left_out(&mut text, english, german, &file);
    }
    text
}

/// Writes the panel's messages of one line each that `msgfmt` writes into
/// an MO file: its name in a context and without, the commands that name
/// it, a tooltip and an accessible name in their contexts, and a command
/// with a mnemonic and an ellipsis.
fn named(text: &mut String, english: &str, german: &str, file: &str) {
    let _ = write!(
        text,
        "\n\
         #. Translators: the panel's name in the sidebar.\n\
         #: src/panels/{file}.rs:12\n\
         msgctxt \"panel\"\n\
         msgid \"{english}\"\n\
         msgstr \"{german}\"\n\
         \n\
         #: src/panels/{file}.rs:14 src/search.rs:40\n\
         msgid \"{english}\"\n\
         msgstr \"{german}\"\n\
         \n\
         #: src/panels/{file}.rs:20\n\
         msgid \"Open {english} Settings\"\n\
         msgstr \"Einstellungen f\u{fc}r \u{bb}{german}\u{ab} \u{f6}ffnen\"\n\
         \n\
         #: src/panels/{file}.rs:22\n\
         msgid \"Show {english}\"\n\
         msgstr \"{german} anzeigen\"\n\
         \n\
         #: src/panels/{file}.rs:23\n\
         msgid \"Hide {english}\"\n\
         msgstr \"{german} ausblenden\"\n\
         \n\
         # Agreed with the German team: the verb comes last.\n\
         #: src/panels/{file}.rs:25\n\
         msgid \"Reset {english}\"\n\
         msgstr \"{german} zur\u{fc}cksetzen\"\n\
         \n\
         #: src/panels/{file}.rs:27\n\
         msgid \"Close {english}\"\n\
         msgstr \"\u{bb}{german}\u{ab} schlie\u{df}en\"\n\
         \n\
         #: src/panels/{file}.rs:29\n\
         msgid \"{english} Overview\"\n\
         msgstr \"\u{dc}bersicht: {german}\"\n\
         \n\
         #: src/search.rs:52\n\
         msgid \"Search in {english}\"\n\
         msgstr \"In \u{bb}{german}\u{ab} suchen\"\n\
         \n\
         #: src/panels/{file}.rs:31\n\
         msgctxt \"tooltip\"\n\
         msgid \"Change {english}\"\n\
         msgstr \"\u{bb}{german}\u{ab} \u{e4}ndern\"\n\
         \n\
         #. The name a screen reader says for the panel's switch.\n\
         #: src/panels/{file}.rs:33\n\
         msgctxt \"accessible name\"\n\
         msgid \"{english} Switch\"\n\
         msgstr \"Schalter f\u{fc}r \u{bb}{german}\u{ab}\"\n\
         \n\
         #: src/panels/{file}.rs:35\n\
         msgid \"_Edit {english}\u{2026}\"\n\
         msgstr \"\u{bb}{german}\u{ab} _bearbeiten \u{2026}\"\n"
    );
}

/// Writes the panel's counted messages and its messages of a C format
/// that `msgfmt` writes into an MO file: two plurals, one whose second form
/// is empty, a message with a tab, and one whose per cent sign is no
/// format's (`no-c-format`).
fn counted_and_formatted(text: &mut String, english: &str, german: &str, file: &str) {
    let _ = write!(
        text,
        "\n\
         #: src/panels/{file}.rs:40\n\
         #, c-format\n\
         msgid \"%d change in {english}\"\n\
         msgid_plural \"%d changes in {english}\"\n\
         msgstr[0] \"%d \u{c4}nderung in \u{bb}{german}\u{ab}\"\n\
         msgstr[1] \"%d \u{c4}nderungen in \u{bb}{german}\u{ab}\"\n\
         \n\
         #: src/panels/{file}.rs:44\n\
         #, c-format\n\
         msgid \"%d setting of {english} was reset\"\n\
         msgid_plural \"%d settings of {english} were reset\"\n\
         msgstr[0] \"%d Einstellung von \u{bb}{german}\u{ab} wurde \"\n\
         \"zur\u{fc}ckgesetzt\"\n\
         msgstr[1] \"%d Einstellungen von \u{bb}{german}\u{ab} wurden \"\n\
         \"zur\u{fc}ckgesetzt\"\n\
         \n\
         # The second form is still to be written.\n\
         #: src/panels/{file}.rs:48\n\
         #, c-format\n\
         msgid \"%d entry in {english}\"\n\
         msgid_plural \"%d entries in {english}\"\n\
         msgstr[0] \"%d Eintrag in \u{bb}{german}\u{ab}\"\n\
         msgstr[1] \"\"\n\
         \n\
         #: src/panels/{file}.rs:52\n\
         #, c-format\n\
         msgid \"Could not open {english}: %s\"\n\
         msgstr \"\u{bb}{german}\u{ab} konnte nicht ge\u{f6}ffnet werden: %s\"\n\
         \n\
         #: src/panels/{file}.rs:56\n\
         #, c-format\n\
         msgid \"{english}:\\t%s\"\n\
         msgstr \"{german}:\\t%s\"\n\
         \n\
         #: src/panels/{file}.rs:58\n\
         #, no-c-format\n\
         msgid \"100% of {english} in use\"\n\
         msgstr \"100 % von \u{bb}{german}\u{ab} belegt\"\n"
    );
}

/// Writes the panel's messages continued over several lines and with the
/// escapes of a line's end, a quote and a backslash, which `msgfmt` writes
/// into an MO file; and those it leaves out: untranslated, a plural
/// untranslated, a fuzzy one under its previous identifier, and two
/// obsolete ones, one in a context.
fn long_and_left_out(text: &mut String, english: &str, german: &str, file: &str) {
    let _ = write!(
        text,
        "\n\
         #: src/panels/{file}.rs:60\n\
         msgid \"\"\n\
         \"The settings of {english} are kept for each user.\\n\"\n\
         \"Changes take effect at once.\"\n\
         msgstr \"\"\n\
         \"Die Einstellungen f\u{fc}r \u{bb}{german}\u{ab} werden f\u{fc}r jeden \"\n\
         \"Benutzer gespeichert.\\n\"\n\
         \"\u{c4}nderungen wirken sofort.\"\n\
         \n\
         #: src/panels/{file}.rs:64\n\
         msgid \"\"\n\
         \"The settings of {english} could not be saved, because there is no \"\n\
         \"space left on the disk.\"\n\
         msgstr \"\"\n\
         \"Die Einstellungen f\u{fc}r \u{bb}{german}\u{ab} konnten nicht gespeichert \"\n\
         \"werden, weil auf dem Datentr\u{e4}ger kein Platz mehr frei ist.\"\n\
         \n\
         #: src/panels/{file}.rs:68\n\
         msgid \"{english} was reset.\\n\"\n\
         msgstr \"\u{bb}{german}\u{ab} wurde zur\u{fc}ckgesetzt.\\n\"\n\
         \n\
         #: src/panels/{file}.rs:70\n\
         msgid \"Name of the \\\"{english}\\\" profile\"\n\
         msgstr \"Name des Profils \\\"{german}\\\"\"\n\
         \n\
         #: src/panels/{file}.rs:72\n\
         msgid \"Press \\\\ to search {english}\"\n\
         msgstr \"\\\\ dr\u{fc}cken, um \u{bb}{german}\u{ab} zu durchsuchen\"\n\
         \n\
         #: src/panels/{file}.rs:80\n\
         msgid \"Advanced {english} Options\"\n\
         msgstr \"\"\n\
         \n\
         #: src/panels/{file}.rs:82\n\
         #, c-format\n\
         msgid \"%d hidden entry in {english}\"\n\
         msgid_plural \"%d hidden entries in {english}\"\n\
         msgstr[0] \"\"\n\
         msgstr[1] \"\"\n\
         \n\
         #: src/panels/{file}.rs:86\n\
         #, fuzzy, c-format\n\
         #| msgid \"{english} changed: %s\"\n\
         msgid \"{english} was changed: %s\"\n\
         msgstr \"\u{bb}{german}\u{ab} wurde ge\u{e4}ndert: %s\"\n\
         \n\
         # Gone since the panels were laid out anew.\n\
         #~ msgid \"Old {english} Page\"\n\
         #~ msgstr \"Alte Seite \u{bb}{german}\u{ab}\"\n\
         \n\
         #, fuzzy\n\
         #~ msgctxt \"panel\"\n\
         #~ msgid \"{english} (old)\"\n\
         #~ msgstr \"{german} (alt)\"\n"
    );
}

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
        settings_in_german(),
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
    // Catalogues of 3, 6, 7, 18 and 19 strings, the header among them, whose
    // tables are 5, 11, 11, 29 and 29 long (the writer's unit test).
    for count in [3, 6, 7, 18, 19] {
        let mut small = String::from("msgid \"\"\nmsgstr \"Language: x\\n\"\n");
        for number in 1..count {
            let _ = write!(small, "\nmsgid \"s {number}\"\nmsgstr \"k {number}\"\n");
        }
        cases.push(small);
    }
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
fn a_large_catalogue_reads_back_from_its_mo_file_as_its_po_writes_it() {
    // The settings app's German catalogue, over a thousand messages in
    // every form a PO file writes (the oracle: the PO file, which msgfmt
    // writes as the same MO file in the oracle test): every message written
    // to an MO file and read back by the crate's reader is the one the PO
    // file holds, one message in a context and without among them, as the
    // file translates them.
    let written = catalogue(&settings_in_german());
    assert_eq!(
        written.entries.len(),
        7 + 26 * PANELS.len(),
        "the header, the app's six messages and each panel's 26, not its obsolete ones"
    );
    let read_back =
        mo::read(&written.mo()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(read_back, as_written(&written));
    assert_eq!(
        read_back.entries.len(),
        6 + 23 * PANELS.len(),
        "the header, five of the app's messages and 23 of each panel's: not the fuzzy ones, not \
         the untranslated ones"
    );
    for (context, identifier, translation) in [
        (None, "Open Settings", "Einstellungen \u{f6}ffnen"),
        (Some("shortcut"), "Open Settings", "Einstellungen anzeigen"),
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
