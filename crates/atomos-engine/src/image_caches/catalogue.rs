// SPDX-License-Identifier: Apache-2.0

//! The journal's catalogue, `/var/lib/systemd/catalog/database`, made as
//! `journalctl --update-catalog` makes it (roadmap M15.102): the
//! explanation of every message identifier the image's catalogue files give,
//! in each language they give it in, which `journalctl -x` shows beside an
//! entry.
//!
//! **What it is made from.** The files named `*.catalog` of
//! `/usr/local/lib/systemd/catalog` and `/usr/lib/systemd/catalog`, in the
//! order of their names; of two with one name the first directory's,
//! systemd's `conf_files_list`. Each is read as systemd's
//! `catalog_import_file` reads it ([`read`]): an entry begins with a line
//! `-- <32 hexadecimal digits>`, optionally its language after them, at the
//! file's start or after an empty line; its text is every line until the
//! next entry's, a run of empty lines kept as one and the empty lines
//! before the next entry left out; a line that begins `#` or `;` is a
//! comment. A file's name says its entries' language -- `systemd.de.catalog`
//! German -- where an entry does not say its own. Of two entries for one
//! identifier and language, the first read stays.
//!
//! **The file.** systemd's database (`src/libsystemd/sd-journal/catalog.c`):
//! a header -- the signature `RHHHKSLP`, two words of flags, the header's
//! and an item's size and the number of items -- one item per entry, each
//! its identifier, its language in 32 bytes and its text's offset, sorted by
//! identifier and then language for the reader's binary search, and the
//! texts, each ended by a NUL, the first byte an empty one.

use std::collections::BTreeMap;

use atomos_modulekit::rootfs::{Rootfs, Unresolvable};

use super::Error;
use super::view::View;

/// Where `journalctl` reads the catalogue.
pub(crate) const DATABASE: &str = "/var/lib/systemd/catalog/database";

/// The directories the catalogue's files are read from, the first preferred.
const DIRECTORIES: [&str; 2] = ["/usr/local/lib/systemd/catalog", "/usr/lib/systemd/catalog"];

/// What a catalogue file's name ends in.
const SUFFIX: &str = ".catalog";

/// The database's signature.
const SIGNATURE: &[u8; 8] = b"RHHHKSLP";

/// The header's size and an item's, as the database records them.
const HEADER: u64 = 40;
/// See [`HEADER`].
const ITEM: u64 = 56;

/// The bytes a language takes in an item, its terminating NUL among them.
const LANGUAGE: usize = 32;

/// One explanation of a catalogue file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The message identifier it explains.
    pub id: [u8; 16],
    /// Its language, or empty for the one every reader falls back to.
    pub language: String,
    /// Its text: its header fields and its body, each line ended.
    pub text: Vec<u8>,
}

/// Why a catalogue file does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {why}")]
pub struct Unread {
    /// The line, counted from 1.
    pub line: usize,
    /// What is wrong with it.
    pub why: &'static str,
}

/// What the catalogue is made from: its two directories.
///
/// # Errors
///
/// [`Unresolvable`] where a path of them goes round the tree's links.
pub(crate) fn view(tree: &Rootfs) -> Result<View<'_>, Unresolvable> {
    let directories: Vec<String> = DIRECTORIES.iter().map(|path| (*path).to_owned()).collect();
    View::of(tree, &[], &directories)
}

/// The language a catalogue file's name says, as systemd's
/// `catalog_file_lang` reads it: what stands between the last `.` and the
/// suffix, 31 bytes at most.
fn file_language(name: &str) -> Option<&str> {
    let stem = name.strip_suffix(SUFFIX)?;
    let (_, language) = stem.rsplit_once('.')?;
    (!language.is_empty() && language.len() < LANGUAGE).then_some(language)
}

/// The lines of `text` as systemd's `read_line` ends them: a run of a
/// line feed, a carriage return and a NUL, each at most once and in any
/// order, is one end, which a NUL closes.
fn lines(text: &[u8]) -> Vec<&[u8]> {
    let ends = |byte: u8| matches!(byte, b'\n' | b'\r' | b'\0');
    let mut lines = Vec::new();
    let mut start = 0;
    let mut index = 0;
    while index < text.len() {
        if ends(text[index]) {
            lines.push(&text[start..index]);
            let mut seen = vec![text[index]];
            while seen.last() != Some(&b'\0')
                && let Some(&next) = text.get(index + 1)
                && ends(next)
                && !seen.contains(&next)
            {
                seen.push(next);
                index += 1;
            }
            start = index + 1;
        }
        index += 1;
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

/// How long an entry's first line is up to the end of its identifier:
/// `-- `, and 32 hexadecimal digits.
const IDENTIFIED: usize = 3 + 32;

/// The identifier of `line`, of an entry's first line's shape -- `-- `, 32
/// bytes, and nothing or a blank after them -- and the language it names
/// after the blank; `None` where the identifier is not hexadecimal.
fn opening(line: &[u8]) -> Option<([u8; 16], Option<&[u8]>)> {
    let digits = line.strip_prefix(b"-- ")?.get(..32)?;
    let language = line.get(IDENTIFIED + 1..);
    if !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut id = [0_u8; 16];
    for (byte, pair) in id.iter_mut().zip(digits.as_chunks::<2>().0) {
        let text = std::str::from_utf8(pair.as_slice()).ok()?;
        *byte = u8::from_str_radix(text, 16).ok()?;
    }
    Some((id, language))
}

/// The entries of the catalogue file `name` whose bytes are `text`, as
/// systemd's `catalog_import_file` reads them.
///
/// # Errors
///
/// [`Unread`] for text before the first entry, an entry without text, a
/// language of less than two bytes or more than 31, or one that is not
/// UTF-8.
pub fn read(name: &str, text: &[u8]) -> Result<Vec<Entry>, Unread> {
    let named = file_language(name);
    let mut entries = Vec::new();
    let mut open: Option<Entry> = None;
    let mut after_empty = true;
    let finish = |entry: Entry, line: usize| {
        if entry.text.is_empty() {
            return Err(Unread {
                line,
                why: "an entry has no text",
            });
        }
        if !entry.language.is_empty() && entry.language.len() < 2 {
            return Err(Unread {
                line,
                why: "a language is shorter than two bytes",
            });
        }
        Ok(entry)
    };
    for (index, line) in lines(text).into_iter().enumerate() {
        let number = index + 1;
        if line.is_empty() {
            after_empty = true;
            continue;
        }
        if line[0] == b'#' || line[0] == b';' {
            continue;
        }
        // An entry's first line by its shape: systemd cuts the line after
        // the identifier before it reads it, so a line of that shape whose
        // identifier does not read is text, cut there.
        let shaped = after_empty
            && line.starts_with(b"-- ")
            && matches!(line.get(IDENTIFIED..=IDENTIFIED), None | Some(b" "))
            && line.len() >= IDENTIFIED;
        if shaped && let Some((id, language)) = opening(line) {
            if let Some(entry) = open.take() {
                entries.push(finish(entry, number)?);
            }
            let language = match language.map(<[u8]>::trim_ascii) {
                Some(language) => {
                    if language.len() < 2 {
                        return Err(Unread {
                            line: number,
                            why: "a language is shorter than two bytes",
                        });
                    }
                    if language.len() >= LANGUAGE {
                        return Err(Unread {
                            line: number,
                            why: "a language is longer than 31 bytes",
                        });
                    }
                    std::str::from_utf8(language).map_err(|_| Unread {
                        line: number,
                        why: "a language is not UTF-8",
                    })?
                }
                None => named.unwrap_or_default(),
            };
            open = Some(Entry {
                id,
                language: language.to_owned(),
                text: Vec::new(),
            });
            after_empty = false;
            continue;
        }
        let Some(entry) = open.as_mut() else {
            return Err(Unread {
                line: number,
                why: "text comes before the first entry's identifier",
            });
        };
        if after_empty {
            entry.text.push(b'\n');
        }
        entry
            .text
            .extend(if shaped { &line[..IDENTIFIED] } else { line });
        entry.text.push(b'\n');
        after_empty = false;
    }
    if let Some(entry) = open {
        entries.push(finish(entry, lines(text).len())?);
    }
    Ok(entries)
}

/// The database, made from `view` alone, or `None` where no file gives an
/// entry: systemd writes no database then, and a reader refuses an empty
/// one.
///
/// # Errors
///
/// [`Error::Catalogue`] for a file that does not read.
pub(crate) fn made(view: &View<'_>) -> Result<Option<Vec<u8>>, Error> {
    let mut files: BTreeMap<&str, String> = BTreeMap::new();
    for directory in DIRECTORIES {
        let Some(key) = view.directory(directory) else {
            continue;
        };
        for (name, _) in view.children(&key) {
            // A hidden file is passed over, as `conf_files_list` does.
            if name.ends_with(SUFFIX) && !name.starts_with('.') {
                files
                    .entry(name)
                    .or_insert_with(|| format!("{directory}/{name}"));
            }
        }
    }
    let mut items: BTreeMap<([u8; 16], String), Vec<u8>> = BTreeMap::new();
    for (name, path) in files {
        // A name the preferred directory holds as no file -- a link to
        // `/dev/null`, which the image does not hold -- masks the other's,
        // as systemd's `conf_files_list` has it.
        let Some(text) = view.read(&path) else {
            continue;
        };
        let entries = read(name, text).map_err(|why| Error::Catalogue {
            path: path.clone(),
            why,
        })?;
        for entry in entries {
            let key = (entry.id, entry.language);
            let text = match items.remove(&key) {
                Some(earlier) => combined(&entry.text, &earlier),
                None => entry.text,
            };
            items.insert(key, text);
        }
    }
    if items.is_empty() {
        return Ok(None);
    }
    Ok(Some(written(&items)))
}

/// An entry read again for an identifier and language already read,
/// `later`, joined to the one held, `earlier`, as systemd's
/// `combine_entries` joins them: the later's header fields, then the
/// earlier's -- a reader takes a field's first -- and the later's body, or
/// the earlier's where the later has none. A text's header ends at its
/// first empty line, which its body begins with.
fn combined(later: &[u8], earlier: &[u8]) -> Vec<u8> {
    fn split(text: &[u8]) -> (&[u8], &[u8]) {
        let header = text
            .windows(2)
            .position(|pair| pair == b"\n\n")
            .map_or(text.len(), |at| at + 1);
        text.split_at(header)
    }
    let ((later_header, later_body), (earlier_header, earlier_body)) =
        (split(later), split(earlier));
    let body = if later_body.is_empty() {
        earlier_body
    } else {
        later_body
    };
    [later_header, earlier_header, body].concat()
}

/// The database's bytes for `items`, in their order: identifier, then
/// language.
fn written(items: &BTreeMap<([u8; 16], String), Vec<u8>>) -> Vec<u8> {
    // A count and an offset are 64-bit words, which a `usize` of the 64-bit
    // machines atomos builds for always fits.
    let count = items.len() as u64;
    let mut file = Vec::new();
    file.extend(SIGNATURE);
    // The compatible flags and the incompatible: none.
    file.extend([0_u8; 8]);
    file.extend(HEADER.to_le_bytes());
    file.extend(count.to_le_bytes());
    file.extend(ITEM.to_le_bytes());
    let mut strings = vec![0_u8];
    let mut placed: BTreeMap<&[u8], u64> = BTreeMap::new();
    for ((id, language), text) in items {
        let offset = if let Some(offset) = placed.get(text.as_slice()) {
            *offset
        } else {
            let offset = strings.len() as u64;
            strings.extend(text);
            strings.push(0);
            placed.insert(text, offset);
            offset
        };
        file.extend(id);
        let mut field = [0_u8; LANGUAGE];
        field[..language.len()].copy_from_slice(language.as_bytes());
        file.extend(field);
        file.extend(offset.to_le_bytes());
    }
    file.extend(strings);
    file
}

#[cfg(test)]
pub(crate) mod tests {
    use atomos_modulekit::rootfs::Rootfs;
    use proptest::prelude::*;

    use super::{DATABASE, Entry, Unread, combined, lines, made, read, view};

    /// The identifier of systemd's "a process dumped its core".
    const CORE: [u8; 16] = [
        0xfc, 0x2e, 0x22, 0xbc, 0x6e, 0xe6, 0x47, 0xb6, 0xb9, 0x07, 0x29, 0xab, 0x34, 0xa2, 0x50,
        0xb1,
    ];

    /// The entries of `database`, read as systemd's reader reads it: the
    /// header's sizes, then each item's identifier, language and text.
    pub(crate) fn entries(database: &[u8]) -> Vec<Entry> {
        assert_eq!(&database[..8], b"RHHHKSLP");
        let number =
            |at: usize| u64::from_le_bytes(database[at..at + 8].try_into().expect("eight"));
        let header = usize::try_from(number(16)).expect("a size");
        let count = usize::try_from(number(24)).expect("a count");
        let item = usize::try_from(number(32)).expect("a size");
        let strings = header + count * item;
        (0..count)
            .map(|index| {
                let at = header + index * item;
                let language = &database[at + 16..at + 48];
                let end = language.iter().position(|byte| *byte == 0).expect("ended");
                let offset = strings + usize::try_from(number(at + 48)).expect("an offset");
                let length = database[offset..]
                    .iter()
                    .position(|byte| *byte == 0)
                    .expect("ended");
                Entry {
                    id: database[at..at + 16].try_into().expect("sixteen"),
                    language: String::from_utf8(language[..end].to_vec()).expect("UTF-8"),
                    text: database[offset..offset + length].to_vec(),
                }
            })
            .collect()
    }

    /// Verifies: REQ-BUILD-712. Technique: syntax. Oracle: specification.
    #[test]
    fn a_file_reads_as_systemd_reads_it() {
        let text = b"# A comment.\n\n-- fc2e22bc6ee647b6b90729ab34a250b1\nSubject: Process dumped core\n\
                     \n\n\nThe process dumped core.\n\n-- FC2E22BC6EE647B6B90729AB34A250B1 de\r\nSubject: \
                     Speicherabzug\r\n; another comment\r\nText.\n";
        assert_eq!(
            read("systemd.catalog", text),
            Ok(vec![
                Entry {
                    id: CORE,
                    language: String::new(),
                    text: b"Subject: Process dumped core\n\nThe process dumped core.\n".to_vec(),
                },
                Entry {
                    id: CORE,
                    language: "de".to_owned(),
                    text: b"Subject: Speicherabzug\nText.\n".to_vec(),
                },
            ])
        );
    }

    /// Verifies: REQ-BUILD-712. Technique: partition. Oracle: specification.
    #[test]
    fn a_line_ends_as_systemd_ends_it() {
        // Each of the three once, in any order, is one end; a NUL closes
        // it; one seen again begins the next.
        assert_eq!(
            lines(b"a\n\0b\r\n\0c\n\rd\0\ne\n\nf\r\0\ng"),
            [&b"a"[..], b"b", b"c", b"d", b"", b"e", b"", b"f", b"", b"g"]
        );
    }

    /// Verifies: REQ-BUILD-712. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_s_name_says_its_entries_language() {
        let text = b"-- fc2e22bc6ee647b6b90729ab34a250b1\nSubject: x\n";
        for (name, language) in [
            ("systemd.de.catalog", "de"),
            ("systemd.be@latin.catalog", "be@latin"),
            ("systemd.catalog", ""),
            ("catalog", ""),
        ] {
            let read = read(name, text).expect("read");
            assert_eq!(read[0].language, language, "{name}");
        }
    }

    /// Verifies: REQ-BUILD-712. Technique: partition. Oracle: specification.
    #[test]
    fn what_systemd_refuses_is_refused_at_its_line() {
        for (text, line, why) in [
            (&b"Subject: x\n"[..], 1, "before the first entry"),
            (
                b"-- fc2e22bc6ee647b6b90729ab34a250b1\n\n-- fc2e22bc6ee647b6b90729ab34a250b2\nx\n",
                3,
                "no text",
            ),
            (b"-- fc2e22bc6ee647b6b90729ab34a250b1\n", 1, "no text"),
            (
                b"-- fc2e22bc6ee647b6b90729ab34a250b1 d\nx\n",
                1,
                "shorter than two",
            ),
            (
                b"-- fc2e22bc6ee647b6b90729ab34a250b1 abcdefghijklmnopqrstuvwxyzabcdef\nx\n",
                1,
                "longer than 31",
            ),
            (
                b"-- fc2e22bc6ee647b6b90729ab34a250b1 \xff\xfe\nx\n",
                1,
                "not UTF-8",
            ),
        ] {
            let Err(Unread {
                line: at,
                why: said,
            }) = read("systemd.catalog", text)
            else {
                panic!("read: {}", String::from_utf8_lossy(text));
            };
            assert_eq!(at, line, "{said}");
            assert!(said.contains(why), "{said}");
        }
        let Err(Unread { why, .. }) = read(
            "systemd.x.catalog",
            b"-- fc2e22bc6ee647b6b90729ab34a250b1\nx\n",
        ) else {
            panic!("a language of one byte read");
        };
        assert!(why.contains("shorter than two"), "{why}");
    }

    /// Verifies: REQ-BUILD-712. Technique: partition. Oracle: specification.
    #[test]
    fn a_line_that_only_looks_like_an_entry_s_first_is_text() {
        // Not after an empty line, not hexadecimal, and longer than an
        // identifier without a space: each is text of the entry before --
        // the one not hexadecimal cut after its identifier, as systemd cuts
        // the line before it reads it.
        let text =
            b"-- fc2e22bc6ee647b6b90729ab34a250b1\nx\n-- fc2e22bc6ee647b6b90729ab34a250b2\n\n\
                     -- zz2e22bc6ee647b6b90729ab34a250b1 cut here\n\n\
                     -- fc2e22bc6ee647b6b90729ab34a250b1x\n";
        let read = read("systemd.catalog", text).expect("read");
        assert_eq!(read.len(), 1);
        assert_eq!(
            read[0].text,
            b"x\n-- fc2e22bc6ee647b6b90729ab34a250b2\n\n-- zz2e22bc6ee647b6b90729ab34a250b1\n\n\
              -- fc2e22bc6ee647b6b90729ab34a250b1x\n"
        );
    }

    /// Verifies: REQ-BUILD-712. Technique: partition. Oracle: specification.
    #[test]
    fn the_database_holds_every_entry_once_sorted_one_read_again_joined() {
        let mut tree = Rootfs::new();
        let write = |tree: &mut Rootfs, path: &str, text: &str| {
            tree.write(path, text.as_bytes(), 0o644).expect("written");
        };
        write(
            &mut tree,
            "/usr/lib/systemd/catalog/systemd.catalog",
            "-- fc2e22bc6ee647b6b90729ab34a250b1\nSubject: core\n\n\
             -- 0027229ca0644181a76c4e92458afa2e\nSubject: first\n",
        );
        write(
            &mut tree,
            "/usr/lib/systemd/catalog/systemd.de.catalog",
            "-- fc2e22bc6ee647b6b90729ab34a250b1\nSubject: core\n",
        );
        // The same name in the preferred directory: the other is not read.
        // An entry read again is joined to the one before it: its header
        // fields first, and the earlier's body where it has none.
        write(
            &mut tree,
            "/usr/local/lib/systemd/catalog/systemd.de.catalog",
            "-- fc2e22bc6ee647b6b90729ab34a250b1\nSubject: Kern\n\nText.\n\n\
             -- fc2e22bc6ee647b6b90729ab34a250b1\nSubject: twice\n",
        );
        write(
            &mut tree,
            "/usr/lib/systemd/catalog/README",
            "not a catalogue",
        );
        // Masked by a link to `/dev/null` of the preferred directory.
        write(
            &mut tree,
            "/usr/lib/systemd/catalog/masked.catalog",
            "-- 1027229ca0644181a76c4e92458afa2e\nSubject: masked\n",
        );
        tree.link("/usr/local/lib/systemd/catalog/masked.catalog", "/dev/null")
            .expect("linked");
        let database = made(&view(&tree).expect("resolves"))
            .expect("made")
            .expect("written");
        let read = entries(&database);
        let summary: Vec<(u8, &str, &[u8])> = read
            .iter()
            .map(|entry| (entry.id[0], entry.language.as_str(), entry.text.as_slice()))
            .collect();
        assert_eq!(
            summary,
            [
                (0x00, "", &b"Subject: first\n"[..]),
                (0xfc, "", b"Subject: core\n"),
                (0xfc, "de", b"Subject: twice\nSubject: Kern\n\nText.\n"),
            ]
        );
        assert_eq!(DATABASE, "/var/lib/systemd/catalog/database");
        assert_eq!(
            made(&view(&tree).expect("resolves")).expect("made"),
            Some(database)
        );
    }

    /// Verifies: REQ-BUILD-712. Technique: partition. Oracle: specification.
    #[test]
    fn equal_texts_are_written_once() {
        let mut tree = Rootfs::new();
        tree.write(
            "/usr/lib/systemd/catalog/one.catalog",
            b"-- 0027229ca0644181a76c4e92458afa2e\nSame.\n\n-- fc2e22bc6ee647b6b90729ab34a250b1\nSame.\n",
            0o644,
        )
        .expect("written");
        let database = made(&view(&tree).expect("resolves"))
            .expect("made")
            .expect("written");
        // The header, two items, the empty string and one text.
        assert_eq!(database.len(), 40 + 2 * 56 + 1 + b"Same.\n\0".len());
    }

    /// Verifies: REQ-BUILD-712. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_of_comments_has_no_entry_and_an_identifier_run_on_opens_none() {
        assert_eq!(read("comments.catalog", b"# One.\n\n# Two.\n"), Ok(vec![]));
        // An identifier followed by anything but a blank begins no entry: the
        // line is text, here before any entry.
        assert_eq!(
            read(
                "run-on.catalog",
                b"-- fc2e22bc6ee647b6b90729ab34a250b1x\nSubject: S\n"
            ),
            Err(Unread {
                line: 1,
                why: "text comes before the first entry's identifier",
            })
        );
    }

    /// Verifies: REQ-BUILD-712. Technique: decision-table. Oracle: specification.
    #[test]
    fn an_entry_read_again_is_joined_as_systemd_joins_it() {
        let earlier = b"Subject: Old\nDefined-By: old\n\nOld body.\n";
        assert_eq!(
            combined(b"Subject: New\n\nNew body.\n", earlier),
            b"Subject: New\nSubject: Old\nDefined-By: old\n\nNew body.\n"
        );
        assert_eq!(
            combined(b"Subject: New\n", earlier),
            b"Subject: New\nSubject: Old\nDefined-By: old\n\nOld body.\n"
        );
    }

    /// Verifies: REQ-BUILD-712. Technique: partition. Oracle: specification.
    #[test]
    fn no_entry_gives_no_database_and_a_file_that_does_not_read_is_named() {
        assert_eq!(
            made(&view(&Rootfs::new()).expect("resolves")).expect("made"),
            None
        );
        let mut tree = Rootfs::new();
        tree.write("/usr/lib/systemd/catalog/bad.catalog", b"text\n", 0o644)
            .expect("written");
        let said = atomos_error::said(&made(&view(&tree).expect("resolves")).expect_err("refused"));
        assert!(
            said.contains("/usr/lib/systemd/catalog/bad.catalog") && said.contains("line 1"),
            "{said}"
        );
    }

    /// Verifies: REQ-BUILD-712. Technique: differential. Oracle: reference.
    #[test]
    #[ignore = "an oracle: needs journalctl, and the mechanism stage runs it"]
    fn journalctl_writes_the_same_explanations_of_the_same_files() {
        // This machine's catalogue files, as systemd installs them, and one of
        // the forms the reader's rules name: comments of both kinds, lines a
        // carriage return ends, empty lines kept as one, a language from the
        // file's name and one from an entry's line, and an entry read again
        // without a body and with one.
        let root = tempfile::tempdir().expect("a directory");
        let catalogue = root.path().join("usr/lib/systemd/catalog");
        std::fs::create_dir_all(&catalogue).expect("made");
        for entry in std::fs::read_dir("/usr/lib/systemd/catalog").expect("read") {
            let entry = entry.expect("an entry");
            atomos_testkit::mode::copied(entry.path(), catalogue.join(entry.file_name()))
                .expect("copied");
        }
        std::fs::write(
            catalogue.join("forms.de.catalog"),
            "# A comment.\n; Another.\n\n-- 1027229ca0644181a76c4e92458afa2e\nSubject: Deutsch\n\
             \n\nZwei leere Zeilen davor.\n\n-- 1027229CA0644181A76C4E92458AFA2E fr\r\nSubject: \
             Fran\u{e7}ais\r\n\r\nCorps.\r\n\n-- 1027229ca0644181a76c4e92458afa2e\nSubject: twice\n\
             \n-- 1027229ca0644181a76c4e92458afa2e fr\nDefined-By: again\n\nAnother body.\n\
             \n-- 2027229ca0644181a76c4e92458afa2e\nSubject: Look-alikes\n\n\
             -- 2027229ca0644181a76c4e92458afaXX and what follows\n\
             A line feed and a carriage return.\n\rAfter them, a line feed and a NUL.\n\0\
             And a NUL alone,\0a NUL and a line feed.\0\nThe end.\n",
        )
        .expect("written");
        std::fs::write(
            catalogue.join(".hidden.catalog"),
            "-- 3027229ca0644181a76c4e92458afa2e\nSubject: Hidden\n",
        )
        .expect("written");

        let tree = super::super::tests::rooted(root.path());
        let ours = entries(
            &made(&view(&tree).expect("resolves"))
                .expect("made")
                .expect("written"),
        );
        let ran = atomos_testkit::run::Run::new("journalctl")
            .args(["--root"])
            .args([root.path()])
            .args(["--update-catalog"])
            .output()
            .expect("journalctl runs");
        assert!(
            ran.status.success(),
            "{}",
            String::from_utf8_lossy(&ran.stderr)
        );
        let theirs = entries(
            &std::fs::read(root.path().join("var/lib/systemd/catalog/database")).expect("written"),
        );
        assert!(ours.len() > 100, "{}", ours.len());
        // Each entry as a person reads it, so that a difference says where.
        let readable = |entries: Vec<Entry>| -> Vec<(String, String, String)> {
            entries
                .into_iter()
                .map(|entry| {
                    let id = format!("{:032x}", u128::from_be_bytes(entry.id));
                    let text = String::from_utf8_lossy(&entry.text).into_owned();
                    (id, entry.language, text)
                })
                .collect()
        };
        let (ours, theirs) = (readable(ours), readable(theirs));
        for (our, their) in ours.iter().zip(&theirs) {
            assert_eq!(our, their);
        }
        assert_eq!(ours.len(), theirs.len());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BUILD-712. Technique: property. Oracle: relation.
        #[test]
        fn an_entry_s_text_is_read_back_as_written(
            lines in proptest::collection::vec("[A-Za-z][A-Za-z .:]{0,20}", 1..6),
        ) {
            let mut text = String::from("-- fc2e22bc6ee647b6b90729ab34a250b1\n");
            for line in &lines {
                text.push_str(line);
                text.push('\n');
            }
            let read = read("x.catalog", text.as_bytes()).expect("read");
            prop_assert_eq!(read.len(), 1);
            prop_assert_eq!(&read[0].text, &text.as_bytes()[36..]);
        }
    }
}
