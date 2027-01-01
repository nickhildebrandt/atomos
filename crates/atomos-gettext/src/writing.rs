// SPDX-License-Identifier: MIT OR Apache-2.0

//! The MO file of a catalogue, written as GNU gettext's `msgfmt` writes it
//! (`write-mo.c`): the same messages, in the same order, with the same hash
//! table, so that the C library finds in it what it finds in `msgfmt`'s --
//! which the oracle test holds byte for byte, among its cases a German
//! catalogue of over a thousand messages in every form a PO file writes.
//! Like `msgfmt`, it leaves the header's `POT-Creation-Date:` out, so that
//! two builds of one translation are the same file. And its PO file, which
//! the reader reads back.

use std::fmt::Write as _;

use crate::{Catalogue, Entry};

/// The magic number an MO file begins with, in the byte order it is
/// written in (little-endian: atomos is built for x86-64 alone, §5).
pub(crate) const MAGIC: u32 = 0x9504_12de;

/// The size of the header: magic, revision, the number of strings, the
/// offsets of the two tables, the hash table's size and its offset.
const HEADER: u32 = 7 * 4;

/// The header's field that `msgfmt` leaves out of an MO file: the date the
/// template was made, which nothing at run time reads and which would make
/// two builds of one translation differ (`write-mo.c`).
const TEMPLATE_DATE: &str = "POT-Creation-Date:";

/// The header entry's `text` -- its first form, the string `msgfmt` looks
/// the field up in, up to its first `NUL` -- as `msgfmt` writes it into an
/// MO file: its `POT-Creation-Date:` line, where a line starts with it,
/// left out with the line's end.
fn undated(text: &str) -> String {
    let start = if text.starts_with(TEMPLATE_DATE) {
        Some(0)
    } else {
        text.find(&format!("\n{TEMPLATE_DATE}")).map(|at| at + 1)
    };
    let Some(start) = start else {
        return text.to_owned();
    };
    let end = text[start..]
        .find('\n')
        .map_or(text.len(), |at| start + at + 1);
    let mut kept = String::with_capacity(text.len());
    kept.push_str(&text[..start]);
    kept.push_str(&text[end..]);
    kept
}

/// What `msgfmt` writes into an MO file: the header entry, fuzzy or not,
/// and every other message that is not fuzzy and whose first form is
/// translated (`msgfmt.c`: "ignore fuzziness of the header entry").
fn written(message: &Entry) -> bool {
    let header = message.identifier.is_empty() && message.context.is_none();
    (header || !message.fuzzy)
        && message
            .translations
            .first()
            .is_some_and(|form| !form.is_empty())
}

/// The PO file of `catalogue`.
pub(crate) fn po(catalogue: &Catalogue) -> Vec<u8> {
    let mut written = String::new();
    for (index, message) in catalogue.entries.iter().enumerate() {
        if index > 0 {
            written.push('\n');
        }
        // A comment or a note of several lines is written a line each,
        // each with its prefix, as `xgettext` writes one: a line break
        // inside one would end the comment and begin a line of the file's.
        for line in message
            .comments
            .iter()
            .flat_map(|comment| comment.split('\n'))
        {
            if line.is_empty() {
                written.push_str("#\n");
            } else {
                let _ = writeln!(written, "# {line}");
            }
        }
        for line in message.notes.iter().flat_map(|note| note.split('\n')) {
            if line.is_empty() {
                written.push_str("#.\n");
            } else {
                let _ = writeln!(written, "#. {line}");
            }
        }
        if message.fuzzy {
            written.push_str("#, fuzzy\n");
        }
        if let Some(context) = &message.context {
            field(&mut written, "msgctxt", context);
        }
        field(&mut written, "msgid", &message.identifier);
        if let Some(plural) = &message.plural {
            field(&mut written, "msgid_plural", plural);
            for (form, translation) in message.translations.iter().enumerate() {
                field(&mut written, &format!("msgstr[{form}]"), translation);
            }
        } else {
            let translation = message.translations.first().map_or("", String::as_str);
            field(&mut written, "msgstr", translation);
        }
    }
    written.into_bytes()
}

/// One field of a PO entry: its keyword and its string, quoted -- on the
/// keyword's line, or, where the string has a line before its last, an
/// empty string there and each line on a line of its own.
fn field(written: &mut String, keyword: &str, text: &str) {
    written.push_str(keyword);
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    if lines.len() > 1 {
        written.push_str(" \"\"\n");
        for line in lines {
            let _ = writeln!(written, "\"{}\"", escaped(line));
        }
    } else {
        let _ = writeln!(written, " \"{}\"", escaped(text));
    }
}

/// A string escaped as GNU gettext's lexer reads it back: the quote, the
/// backslash and every control character.
fn escaped(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\t' => escaped.push_str("\\t"),
            '\r' => escaped.push_str("\\r"),
            control if control.is_ascii_control() => {
                let _ = write!(escaped, "\\{:03o}", u32::from(control));
            }
            other => escaped.push(other),
        }
    }
    escaped
}

/// The MO file of `catalogue`.
pub(crate) fn mo(catalogue: &Catalogue) -> Vec<u8> {
    let mut entries: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = catalogue
        .entries
        .iter()
        .filter(|message| written(message))
        .map(|message| {
            let key = message.key().into_bytes();
            let mut original = key.clone();
            if let Some(plural) = &message.plural {
                original.push(0);
                original.extend_from_slice(plural.as_bytes());
            }
            let mut forms = message.translations.clone();
            if let (true, Some(first)) = (key.is_empty(), forms.first_mut()) {
                *first = undated(first);
            }
            let translation = forms.join("\0").into_bytes();
            (key, original, translation)
        })
        .collect();
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    let count = u32::try_from(entries.len()).unwrap_or(u32::MAX);
    let table_size = hash_table_size(count);
    let originals_at = HEADER;
    let translations_at = originals_at + count * 8;
    let hash_at = translations_at + count * 8;
    let mut strings_at = hash_at + table_size * 4;

    let mut file = Vec::new();
    for word in [
        MAGIC,
        0,
        count,
        originals_at,
        translations_at,
        table_size,
        hash_at,
    ] {
        file.extend_from_slice(&word.to_le_bytes());
    }
    for column in [1, 2] {
        for entry in &entries {
            let string = if column == 1 { &entry.1 } else { &entry.2 };
            let length = u32::try_from(string.len()).unwrap_or(u32::MAX);
            file.extend_from_slice(&length.to_le_bytes());
            file.extend_from_slice(&strings_at.to_le_bytes());
            strings_at = strings_at.saturating_add(length).saturating_add(1);
        }
    }
    let mut table = vec![0_u32; usize::try_from(table_size).unwrap_or(0)];
    for (number, entry) in (1_u32..).zip(&entries) {
        let hash = hash(&entry.0);
        let mut slot = hash % table_size;
        if table[slot as usize] != 0 {
            let step = 1 + hash % (table_size - 2);
            while table[slot as usize] != 0 {
                slot = if slot >= table_size - step {
                    slot - (table_size - step)
                } else {
                    slot + step
                };
            }
        }
        table[slot as usize] = number;
    }
    for slot in table {
        file.extend_from_slice(&slot.to_le_bytes());
    }
    for column in [1, 2] {
        for entry in &entries {
            file.extend_from_slice(if column == 1 { &entry.1 } else { &entry.2 });
            file.push(0);
        }
    }
    file
}

/// The size of the hash table `msgfmt` gives `count` strings: the first
/// size it takes from four thirds of the count up, and at least three.
fn hash_table_size(count: u32) -> u32 {
    first_size(count.saturating_mul(4) / 3).max(3)
}

/// The smallest odd number from `seed` up that `msgfmt` takes for a hash
/// table's size: one, or a prime of five or more. `msgfmt` takes 1 for a
/// prime and passes 3 over, so that a table is three long only by the
/// floor of [`hash_table_size`]. Past the largest prime a `u32` holds, a
/// count no MO file's 32-bit offsets could reach, it is `u32::MAX`, as the
/// file's other sizes saturate.
fn first_size(seed: u32) -> u32 {
    (seed | 1..=u32::MAX)
        .step_by(2)
        .find(|candidate| size_taken(*candidate))
        .unwrap_or(u32::MAX)
}

/// Whether `msgfmt` takes the odd number `candidate` for a hash table's
/// size: where it is 1, or five or more and divided by no odd number from
/// three up whose square does not pass it.
fn size_taken(candidate: u32) -> bool {
    let candidate = u64::from(candidate);
    candidate == 1
        || (candidate >= 5
            && (3_u64..)
                .step_by(2)
                .take_while(|divisor| divisor * divisor <= candidate)
                .all(|divisor| !candidate.is_multiple_of(divisor)))
}

/// The hash the C library looks a key up by (`hash-string.c`, `hashpjw`),
/// computed in a word of 64 bits as on x86-64 and cut to 32, as `msgfmt`
/// and `dcigettext.c` both cut it.
pub(crate) fn hash(key: &[u8]) -> u32 {
    hash_of(key.iter().copied())
}

/// [`hash`] of the bytes `key` yields, which a lookup gives piece by piece
/// -- a context, `EOT` and an identifier -- without joining them first.
pub(crate) fn hash_of(key: impl Iterator<Item = u8>) -> u32 {
    let mut value: u64 = 0;
    for byte in key {
        value = (value << 4).wrapping_add(u64::from(byte));
        let high = value & (0xf << 28);
        if high != 0 {
            value ^= high >> 24;
            value ^= high;
        }
    }
    let [first, second, third, fourth, ..] = value.to_le_bytes();
    u32::from_le_bytes([first, second, third, fourth])
}

#[cfg(test)]
mod tests {
    use proptest::prelude::proptest;

    use super::{escaped, first_size, hash, hash_table_size, size_taken, undated};
    use crate::{Catalogue, Entry, read};

    /// Verifies: R9.5. Technique: boundary. Oracle: reference.
    #[test]
    fn the_template_s_date_is_left_out_of_the_mo_file_s_header() {
        // GNU gettext's msgfmt (write-mo.c, as the oracle test holds it on
        // the large German catalogue tests/mo.rs writes): the header's
        // POT-Creation-Date line is not written, wherever it stands; a
        // field that merely holds the words is kept.
        let date = "POT-Creation-Date: 2025-04-02 01:44+0000";
        assert_eq!(undated(&format!("A: 1\n{date}\nB: 2\n")), "A: 1\nB: 2\n");
        assert_eq!(undated(&format!("{date}\nB: 2\n")), "B: 2\n");
        assert_eq!(undated(&format!("A: 1\n{date}")), "A: 1\n");
        assert_eq!(undated(date), "");
        assert_eq!(
            undated(&format!("X-Note: {date}\n")),
            format!("X-Note: {date}\n")
        );
        let header = |text: &str| Catalogue {
            entries: vec![Entry {
                translations: vec![text.to_owned()],
                ..Entry::default()
            }],
        };
        let dated = header(&format!("Language: de\n{date}\n"));
        assert_eq!(dated.mo(), header("Language: de\n").mo());
        // Only the header's: a message's translation keeps the words.
        let mut message = header(&format!("{date}\n"));
        message.entries[0].identifier = "Date".to_owned();
        assert!(
            message
                .mo()
                .windows(date.len())
                .any(|window| window == date.as_bytes())
        );
    }

    #[test]
    fn a_catalogue_is_written_as_a_po_file_and_read_back_whole() {
        let catalogue = Catalogue {
            entries: vec![
                Entry {
                    translations: vec![
                        "Language: de\nPlural-Forms: nplurals=2; plural=(n != 1);\n".to_owned(),
                    ],
                    fuzzy: true,
                    ..Entry::default()
                },
                Entry {
                    context: Some("verb".to_owned()),
                    identifier: "Open".to_owned(),
                    translations: vec!["\u{d6}ffnen".to_owned()],
                    comments: vec!["From GNOME Files.".to_owned(), String::new()],
                    notes: vec![
                        "Translators: a menu item".to_owned(),
                        "and a button".to_owned(),
                    ],
                    ..Entry::default()
                },
                Entry {
                    identifier: "%d file".to_owned(),
                    plural: Some("%d files".to_owned()),
                    translations: vec!["%d Datei".to_owned(), "%d Dateien".to_owned()],
                    ..Entry::default()
                },
                Entry {
                    identifier: "Say \"\\\t\r\u{7}\"".to_owned(),
                    translations: vec![String::new()],
                    ..Entry::default()
                },
            ],
        };
        let written = String::from_utf8(catalogue.po()).unwrap_or_default();
        assert_eq!(
            written,
            "#, fuzzy\nmsgid \"\"\nmsgstr \"\"\n\"Language: de\\n\"\n\"Plural-Forms: nplurals=2; plural=(n != 1);\\n\"\n\n\
             # From GNOME Files.\n#\n#. Translators: a menu item\n#. and a button\nmsgctxt \"verb\"\nmsgid \"Open\"\nmsgstr \"\u{d6}ffnen\"\n\n\
             msgid \"%d file\"\nmsgid_plural \"%d files\"\nmsgstr[0] \"%d Datei\"\nmsgstr[1] \"%d Dateien\"\n\n\
             msgid \"Say \\\"\\\\\\t\\r\\007\\\"\"\nmsgstr \"\"\n"
        );
        assert_eq!(read(written.as_bytes()), Ok(catalogue));
        assert_eq!(Catalogue::default().po(), b"");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_text_is_escaped_so_that_it_reads_back(
            text in "\\PC{0,40}|[\\x00-\\x7f]{0,40}",
            lines in proptest::collection::vec("[a-z .,:|~#\t-]{0,8}", 1..4),
        ) {
            // A comment and a note of several lines, each line written with
            // its prefix and read back as a line of its own, trimmed as
            // every line of the file is: a note's one space after `#.`
            // taken off, a comment's every blank before it.
            let several = lines.join("\n");
            let catalogue = Catalogue {
                entries: vec![Entry {
                    identifier: format!("x{text}"),
                    translations: vec![text.clone()],
                    comments: vec![escaped(&text).trim().to_owned(), several.clone()],
                    notes: vec![escaped(&text).trim().to_owned(), several],
                    ..Entry::default()
                }],
            };
            let lines_of = |trimmed: fn(&str) -> &str| {
                std::iter::once(escaped(&text).trim().to_owned())
                    .chain(lines.iter().map(|line| trimmed(line).to_owned()))
                    .collect::<Vec<_>>()
            };
            let wanted = Catalogue {
                entries: vec![Entry {
                    comments: lines_of(str::trim),
                    notes: lines_of(str::trim_end),
                    ..catalogue.entries[0].clone()
                }],
            };
            let read = read(&catalogue.po());
            assert_eq!(read, Ok(wanted));
        }
    }

    #[test]
    fn primes_are_found_as_msgfmt_finds_them() {
        let found: Vec<u32> = (1..40)
            .step_by(2)
            .filter(|candidate| size_taken(*candidate))
            .collect();
        // `msgfmt` takes one for a prime and three for none, and sizes its
        // tables by what it takes.
        assert_eq!(found, [1, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]);
        assert_eq!(first_size(0), 1);
        assert_eq!(first_size(2), 5);
        assert_eq!(first_size(8), 11);
        assert_eq!(first_size(24), 29);
        assert_eq!(hash_table_size(0), 3);
        assert_eq!(hash_table_size(1), 3);
        assert_eq!(hash_table_size(2), 5);
        assert_eq!(hash_table_size(6), 11);
        assert_eq!(hash_table_size(300), 401);
    }

    /// Verifies: R9.5. Technique: boundary. Oracle: reference -- `msgfmt`'s
    /// table sizes for these counts, which the oracle test
    /// (`tests/mo.rs`, `the_mo_file_is_msgfmt_s_byte_for_byte`) holds byte
    /// for byte on a catalogue of each count.
    #[test]
    fn a_small_catalogue_s_table_is_as_long_as_msgfmt_makes_it() {
        // Four thirds of each count, made odd, is 5, 9 or 25: five is
        // taken, and the squares nine and 25 are passed over for 11 and 29.
        for (count, size) in [(3, 5), (6, 11), (7, 11), (18, 29), (19, 29)] {
            assert_eq!(hash_table_size(count), size, "{count} strings");
        }
    }

    #[test]
    fn the_hash_is_hashpjw_cut_to_a_word() {
        assert_eq!(hash(b""), 0);
        assert_eq!(hash(b"a"), 0x61);
        assert_eq!(hash(b"ab"), 0x672);
        // From the eighth character on, the high nibble is folded back in.
        assert_eq!(hash(b"abcdefgh"), 0x089a_baa8);
        assert_eq!(hash(b"Calculator"), 0x0ac6_1342);
        assert_eq!(hash("\u{d6}ffnen\u{4}x".as_bytes()), 0x0cd4_7278);
    }
}
