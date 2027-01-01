// SPDX-License-Identifier: MIT OR Apache-2.0

//! A PO file read: entries, their comments and flags, quoted strings joined
//! and unescaped as GNU gettext's own lexer (`po-lex.c`) does, every refusal
//! naming its line.

use crate::{Catalogue, Entry};

atomos_error::error! {
    /// Why a PO file was refused. Every variant names the line, counted from one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The file is not UTF-8.
        #[error("the catalogue is not UTF-8 at byte {offset}")]
        Encoding {
            /// Where the first byte that is not was found, counted from nought.
            offset: usize,
        },
        /// The header declares another charset than UTF-8.
        #[error("the catalogue's header declares the charset {charset}, and only UTF-8 is read")]
        Charset {
            /// What the header's `Content-Type` names.
            charset: String,
        },
        /// A line is neither a keyword, a quoted string nor a comment.
        #[error("line {line}: {word} is no keyword of a PO file")]
        Keyword {
            /// The line.
            line: usize,
            /// What starts it.
            word: String,
        },
        /// A string is not quoted, or its quote is not closed.
        #[error("line {line}: a string is not enclosed in double quotes")]
        Unquoted {
            /// The line.
            line: usize,
        },
        /// A backslash is followed by what no escape is.
        #[error("line {line}: \\{sequence} is no escape of a PO file")]
        Escape {
            /// The line.
            line: usize,
            /// What follows the backslash.
            sequence: char,
        },
        /// An escape makes bytes that are not UTF-8.
        #[error("line {line}: an escaped string is not UTF-8")]
        EscapedEncoding {
            /// The line.
            line: usize,
        },
        /// A keyword or a string comes where the entry does not take it: a
        /// translation before its original, a string with nothing to continue,
        /// a field said twice.
        #[error("line {line}: {what} comes out of order")]
        Order {
            /// The line.
            line: usize,
            /// What came.
            what: &'static str,
        },
        /// The forms of a plural translation are not numbered 0, 1, 2 in turn,
        /// or a plural form is given to a message that has none, or one form to
        /// a message that has several.
        #[error("line {line}: the translation's forms do not match the message's")]
        Forms {
            /// The line.
            line: usize,
        },
        /// An entry ends without its translation.
        #[error("line {line}: the entry has no msgstr")]
        Incomplete {
            /// The line the entry began on.
            line: usize,
        },
        /// Two entries have one key.
        #[error("line {line}: the message is defined twice")]
        Duplicate {
            /// The line of the second.
            line: usize,
        },
    }
}

/// What the field a quoted string continues is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Context,
    Identifier,
    Plural,
    Translation(usize),
}

/// An entry being read: its fields, in the order they came.
#[derive(Debug, Default)]
struct Parsed {
    began: usize,
    context: Option<String>,
    identifier: Option<String>,
    plural: Option<String>,
    translations: Vec<String>,
    fuzzy: bool,
    comments: Vec<String>,
    notes: Vec<String>,
    last: Option<Field>,
}

impl Parsed {
    fn begun(&self) -> bool {
        self.context.is_some() || self.identifier.is_some()
    }

    fn field(&mut self, field: Field) -> &mut String {
        match field {
            Field::Context => self.context.get_or_insert_with(String::new),
            Field::Identifier => self.identifier.get_or_insert_with(String::new),
            Field::Plural => self.plural.get_or_insert_with(String::new),
            Field::Translation(form) => {
                if self.translations.len() <= form {
                    self.translations.resize(form + 1, String::new());
                }
                &mut self.translations[form]
            }
        }
    }
}

/// Reads a PO file: every entry but the obsolete ones (`#~`, whose
/// comments, notes and flags go with them), its flags read for `fuzzy`, and
/// its translator's comments (`#` and any text but `,` `.` `:` `|` `~`
/// after it, its leading blanks taken off) and extracted comments (`#.`)
/// kept, in the order the file lists them.
///
/// # Errors
///
/// [`Error`], naming the line, where the file is not UTF-8 or its header
/// declares another charset, where a line is no keyword, string or comment,
/// a string is not quoted or escaped as GNU gettext's lexer reads one, a
/// field comes out of order or twice, a plural translation's forms do not
/// match the message, an entry has no translation, or two entries have one
/// key.
pub fn read(written: &[u8]) -> Result<Catalogue, Error> {
    let text = std::str::from_utf8(written).map_err(|error| Error::Encoding {
        offset: error.valid_up_to(),
    })?;
    let mut catalogue = Catalogue::default();
    let mut entry = Parsed::default();
    let mut fuzzy_next = false;
    let mut comments_next = Vec::new();
    let mut notes_next = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(comment) = line.strip_prefix('#') {
            if !entry.translations.is_empty() {
                finish(&mut catalogue, &mut entry)?;
            }
            if let Some(flags) = comment.strip_prefix(',') {
                fuzzy_next |= flags.split(',').any(|flag| flag.trim() == "fuzzy");
            }
            if let Some(note) = comment.strip_prefix('.') {
                notes_next.push(note.strip_prefix(' ').unwrap_or(note).to_owned());
            }
            if comment.starts_with('~') {
                // An obsolete entry's line: what was gathered for the next
                // entry was the obsolete one's, which is not read.
                comments_next.clear();
                notes_next.clear();
                fuzzy_next = false;
            } else if !comment.starts_with([',', '.', ':', '|']) {
                comments_next.push(comment.trim_start().to_owned());
            }
            continue;
        }
        if line.starts_with('"') {
            let Some(field) = entry.last else {
                return Err(Error::Order {
                    line: number,
                    what: "a string",
                });
            };
            let value = unquoted(line, number)?;
            entry.field(field).push_str(&value);
            continue;
        }
        let (keyword, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        let field = field_of(keyword, number)?;
        let indexed = keyword.starts_with("msgstr[");
        if matches!(field, Field::Context | Field::Identifier) && !entry.translations.is_empty() {
            finish(&mut catalogue, &mut entry)?;
        }
        placed(&entry, field, indexed, number)?;
        if !entry.begun() {
            entry.began = number;
            entry.fuzzy = std::mem::take(&mut fuzzy_next);
            entry.comments = std::mem::take(&mut comments_next);
            entry.notes = std::mem::take(&mut notes_next);
        }
        let value = unquoted(rest.trim(), number)?;
        entry.field(field).push_str(&value);
        entry.last = Some(field);
    }
    if entry.begun() {
        finish(&mut catalogue, &mut entry)?;
    }
    match refused_charset(&catalogue) {
        Some(charset) => Err(Error::Charset { charset }),
        None => Ok(catalogue),
    }
}

/// The charset `catalogue`'s header declares in its `Content-Type`, where
/// it is one whose bytes are not UTF-8's: none where it declares UTF-8, its
/// subset ASCII or the template's placeholder `CHARSET`, or nothing. The
/// one judgement of both readers, the PO file's and the MO file's.
pub(crate) fn refused_charset(catalogue: &Catalogue) -> Option<String> {
    let declared = catalogue.header("Content-Type")?;
    let charset = declared
        .split(';')
        .find_map(|part| part.trim().strip_prefix("charset="))
        .unwrap_or("UTF-8")
        .trim();
    (!["UTF-8", "CHARSET", "ASCII", "US-ASCII"]
        .iter()
        .any(|known| known.eq_ignore_ascii_case(charset)))
    .then(|| charset.to_owned())
}

/// The field a keyword opens.
fn field_of(keyword: &str, line: usize) -> Result<Field, Error> {
    match keyword {
        "msgctxt" => Ok(Field::Context),
        "msgid" => Ok(Field::Identifier),
        "msgid_plural" => Ok(Field::Plural),
        "msgstr" => Ok(Field::Translation(0)),
        _ => {
            let form = keyword
                .strip_prefix("msgstr[")
                .and_then(|rest| rest.strip_suffix(']'))
                .and_then(|form| form.parse().ok());
            form.map(Field::Translation).ok_or_else(|| Error::Keyword {
                line,
                word: keyword.to_owned(),
            })
        }
    }
}

/// Whether `field` may come now in `entry`: in the order context,
/// identifier, plural, translations, each once, the forms numbered in turn
/// -- `msgstr[n]` for a message with a plural form, `msgstr` for one
/// without (`indexed`).
fn placed(entry: &Parsed, field: Field, indexed: bool, line: usize) -> Result<(), Error> {
    let out_of_order = |what| Err(Error::Order { line, what });
    match field {
        Field::Context if entry.begun() => out_of_order("msgctxt"),
        Field::Identifier if entry.identifier.is_some() => out_of_order("msgid"),
        Field::Plural
            if entry.identifier.is_none()
                || entry.plural.is_some()
                || !entry.translations.is_empty() =>
        {
            out_of_order("msgid_plural")
        }
        Field::Translation(_) if entry.identifier.is_none() => out_of_order("msgstr"),
        Field::Translation(form)
            if form != entry.translations.len() || indexed != entry.plural.is_some() =>
        {
            Err(Error::Forms { line })
        }
        _ => Ok(()),
    }
}

/// The entry read so far, added to the catalogue, and the next begun.
fn finish(catalogue: &mut Catalogue, entry: &mut Parsed) -> Result<(), Error> {
    let done = std::mem::take(entry);
    let Some(identifier) = done.identifier else {
        return Err(Error::Incomplete { line: done.began });
    };
    if done.translations.is_empty() {
        return Err(Error::Incomplete { line: done.began });
    }
    let message = Entry {
        context: done.context,
        identifier,
        plural: done.plural,
        translations: done.translations,
        fuzzy: done.fuzzy,
        comments: done.comments,
        notes: done.notes,
    };
    if catalogue
        .entries
        .iter()
        .any(|known| known.context == message.context && known.identifier == message.identifier)
    {
        return Err(Error::Duplicate { line: done.began });
    }
    catalogue.entries.push(message);
    Ok(())
}

/// A quoted string unescaped as GNU gettext's lexer unescapes it: `\n`,
/// `\t`, `\b`, `\r`, `\f`, `\v`, `\a`, `\\`, `\"`, `\?`, up to three octal
/// digits and `\x` with hexadecimal digits, each of the last two one byte.
fn unquoted(written: &str, line: usize) -> Result<String, Error> {
    let inner = written
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .filter(|_| written.len() >= 2)
        .ok_or(Error::Unquoted { line })?;
    let mut bytes = Vec::with_capacity(inner.len());
    let mut characters = inner.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '"' => return Err(Error::Unquoted { line }),
            '\\' => {
                let Some(escaped) = characters.next() else {
                    return Err(Error::Unquoted { line });
                };
                let simple = match escaped {
                    'n' => Some(b'\n'),
                    't' => Some(b'\t'),
                    'b' => Some(0x08),
                    'r' => Some(b'\r'),
                    'f' => Some(0x0c),
                    'v' => Some(0x0b),
                    'a' => Some(0x07),
                    '\\' => Some(b'\\'),
                    '"' => Some(b'"'),
                    '?' => Some(b'?'),
                    _ => None,
                };
                if let Some(byte) = simple {
                    bytes.push(byte);
                } else if let Some(first) = escaped.to_digit(8) {
                    let mut value = first;
                    for _ in 0..2 {
                        match characters.peek().and_then(|digit| digit.to_digit(8)) {
                            Some(digit) => {
                                value = value * 8 + digit;
                                characters.next();
                            }
                            None => break,
                        }
                    }
                    bytes.push(u8::try_from(value).map_err(|_| Error::Escape {
                        line,
                        sequence: escaped,
                    })?);
                } else if escaped == 'x' {
                    let mut value: u32 = 0;
                    let mut digits = 0;
                    while let Some(digit) = characters.peek().and_then(|digit| digit.to_digit(16)) {
                        value = value.saturating_mul(16).saturating_add(digit);
                        digits += 1;
                        characters.next();
                    }
                    if digits == 0 {
                        return Err(Error::Escape {
                            line,
                            sequence: 'x',
                        });
                    }
                    bytes.push(u8::try_from(value).map_err(|_| Error::Escape {
                        line,
                        sequence: 'x',
                    })?);
                } else {
                    return Err(Error::Escape {
                        line,
                        sequence: escaped,
                    });
                }
            }
            _ => {
                let mut encoded = [0; 4];
                bytes.extend_from_slice(character.encode_utf8(&mut encoded).as_bytes());
            }
        }
    }
    String::from_utf8(bytes).map_err(|_| Error::EscapedEncoding { line })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{Error, read};
    use crate::{Catalogue, Entry};

    fn catalogue(written: &str) -> Catalogue {
        read(written.as_bytes()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    fn refused(written: &[u8]) -> Error {
        match read(written) {
            Ok(catalogue) => panic!("read as {catalogue:?}"),
            Err(error) => error,
        }
    }

    const GERMAN: &str = r#"# German translation.
# Copyright (C) the translators.
msgid ""
msgstr ""
"Project-Id-Version: calculator\n"
"Language: de\n"
"Content-Type: text/plain; charset=UTF-8\n"
"Plural-Forms: nplurals=2; plural=(n != 1);\n"

#: src/window.c:10
#. Translators: the menu
# From GNOME Files.
#
#| msgid "Files"
msgid "File"
msgstr "Datei"

#, fuzzy, c-format
msgid "Edit"
msgstr "Bearbeiten"

msgctxt "verb"
msgid "Open"
msgstr "Offnen…"

msgid "%d file"
msgid_plural "%d files"
msgstr[0] "%d Datei"
msgstr[1] "%d Dateien"

msgid ""
"A long "
"message\n"
msgstr ""
"Eine lange "
"Meldung\n"

#~ msgid "Gone"
#~ msgstr "Weg"
"#;

    /// Verifies: R9.5. Technique: error guessing -- the comments, note and
    /// flag of an obsolete entry before a live one, and a comment with no
    /// space after its mark. Oracle: GNU gettext's reading -- an obsolete
    /// entry's lines are its own, and a line of the mark and any text but
    /// `,` `.` `:` `|` `~` a translator's comment.
    #[test]
    fn an_obsolete_entry_s_comments_stay_with_it() {
        let read = catalogue(
            "#,fuzzy\n# Its comment.\n#. Its note.\n#~ msgid \"Gone\"\n#~ msgstr \"Weg\"\n\n\
             #Unspaced.\nmsgid \"Open\"\nmsgstr \"\u{d6}ffnen\"\n",
        );
        assert_eq!(read.entries.len(), 1);
        assert_eq!(read.entries[0].comments, ["Unspaced."]);
        assert_eq!(read.entries[0].notes, Vec::<String>::new());
        assert!(!read.entries[0].fuzzy);
    }

    #[test]
    fn a_catalogue_is_read_entry_by_entry_with_its_flags() {
        let read = catalogue(GERMAN);
        let keys: Vec<String> = read.entries.iter().map(Entry::key).collect();
        assert_eq!(
            keys,
            [
                "",
                "File",
                "Edit",
                "verb\u{4}Open",
                "%d file",
                "A long message\n"
            ]
        );
        assert_eq!(read.entries[1].translations, ["Datei"]);
        assert!(!read.entries[1].fuzzy);
        // A translator's comment is a line that begins with the mark and no
        // other mark; a reference (`#:`), a previous identifier (`#|`), a
        // flag and a note are none.
        assert_eq!(
            read.entries[0].comments,
            ["German translation.", "Copyright (C) the translators."]
        );
        assert_eq!(read.entries[1].comments, ["From GNOME Files.", ""]);
        assert_eq!(read.entries[1].notes, ["Translators: the menu"]);
        assert_eq!(read.entries[2].comments, Vec::<String>::new());
        assert!(read.entries[2].fuzzy);
        assert_eq!(read.entries[3].translations, ["Offnen…"]);
        assert_eq!(read.entries[4].plural.as_deref(), Some("%d files"));
        assert_eq!(read.entries[4].translations, ["%d Datei", "%d Dateien"]);
        assert_eq!(read.entries[5].translations, ["Eine lange Meldung\n"]);
        assert_eq!(read.header("Language"), Some("de"));
    }

    #[test]
    fn every_escape_gettext_knows_is_read() {
        let read =
            catalogue("msgid \"a\\n\\t\\b\\r\\f\\v\\a\\\\\\\"\\?\\101\\x42\\7\"\nmsgstr \"x\"\n");
        assert_eq!(
            read.entries[0].identifier,
            "a\n\t\u{8}\r\u{c}\u{b}\u{7}\\\"?AB\u{7}"
        );
        let octal_then_digit = catalogue("msgid \"\\1018\"\nmsgstr \"x\"\n");
        assert_eq!(octal_then_digit.entries[0].identifier, "A8");
    }

    #[test]
    fn a_comment_after_a_translation_closes_the_entry() {
        let read =
            catalogue("msgid \"a\"\nmsgstr \"b\"\n# next\n#, fuzzy\nmsgid \"c\"\nmsgstr \"d\"\n");
        assert_eq!(read.entries.len(), 2);
        assert!(!read.entries[0].fuzzy);
        assert!(read.entries[1].fuzzy);
    }

    #[test]
    fn what_is_not_a_catalogue_is_refused_at_its_line() {
        let cases: [(&[u8], Error); 12] = [
            (
                b"msgid \"a\"\nmsgstr \"\xff\"\n",
                Error::Encoding { offset: 18 },
            ),
            (
                b"msgid \"a\"\nmsgtext \"b\"\n",
                Error::Keyword {
                    line: 2,
                    word: "msgtext".to_owned(),
                },
            ),
            (
                b"msgid \"a\"\nmsgstr[x] \"b\"\n",
                Error::Keyword {
                    line: 2,
                    word: "msgstr[x]".to_owned(),
                },
            ),
            (b"msgid a\nmsgstr \"b\"\n", Error::Unquoted { line: 1 }),
            (b"msgid \"\nmsgstr \"b\"\n", Error::Unquoted { line: 1 }),
            (
                b"msgid \"a\"b\"\nmsgstr \"b\"\n",
                Error::Unquoted { line: 1 },
            ),
            (
                b"msgid \"a\\\"\nmsgstr \"b\"\n",
                Error::Unquoted { line: 1 },
            ),
            (
                b"msgid \"a\\q\"\nmsgstr \"b\"\n",
                Error::Escape {
                    line: 1,
                    sequence: 'q',
                },
            ),
            (
                b"msgid \"a\\x\"\nmsgstr \"b\"\n",
                Error::Escape {
                    line: 1,
                    sequence: 'x',
                },
            ),
            (
                b"msgid \"a\\x100\"\nmsgstr \"b\"\n",
                Error::Escape {
                    line: 1,
                    sequence: 'x',
                },
            ),
            (
                b"msgid \"a\\777\"\nmsgstr \"b\"\n",
                Error::Escape {
                    line: 1,
                    sequence: '7',
                },
            ),
            (
                b"msgid \"\\xff\"\nmsgstr \"b\"\n",
                Error::EscapedEncoding { line: 1 },
            ),
        ];
        for (written, expected) in cases {
            assert_eq!(
                refused(written),
                expected,
                "{}",
                String::from_utf8_lossy(written)
            );
        }
    }

    #[test]
    fn an_entry_out_of_its_order_or_incomplete_is_refused_at_its_line() {
        let cases: [(&[u8], Error); 16] = [
            (
                b"\"a\"\nmsgid \"a\"\n",
                Error::Order {
                    line: 1,
                    what: "a string",
                },
            ),
            (
                b"msgstr \"a\"\n",
                Error::Order {
                    line: 1,
                    what: "msgstr",
                },
            ),
            (
                b"msgid \"a\"\nmsgctxt \"c\"\n",
                Error::Order {
                    line: 2,
                    what: "msgctxt",
                },
            ),
            (
                b"msgid \"a\"\nmsgid \"b\"\n",
                Error::Order {
                    line: 2,
                    what: "msgid",
                },
            ),
            (
                b"msgid_plural \"a\"\n",
                Error::Order {
                    line: 1,
                    what: "msgid_plural",
                },
            ),
            (
                b"msgid \"a\"\nmsgstr \"b\"\nmsgid_plural \"c\"\n",
                Error::Order {
                    line: 3,
                    what: "msgid_plural",
                },
            ),
            (b"msgid \"a\"\nmsgstr[1] \"b\"\n", Error::Forms { line: 2 }),
            (b"msgid \"a\"\nmsgstr[0] \"b\"\n", Error::Forms { line: 2 }),
            (
                b"msgid \"a\"\nmsgid_plural \"b\"\nmsgstr \"c\"\n",
                Error::Forms { line: 3 },
            ),
            (
                b"msgid \"a\"\nmsgstr \"b\"\nmsgstr[1] \"c\"\n",
                Error::Forms { line: 3 },
            ),
            (
                b"msgid \"a\"\nmsgid_plural \"b\"\nmsgstr[0] \"c\"\nmsgstr[0] \"d\"\n",
                Error::Forms { line: 4 },
            ),
            (b"msgid \"a\"\n", Error::Incomplete { line: 1 }),
            (
                b"msgctxt \"a\"\nmsgstr \"b\"\n",
                Error::Order {
                    line: 2,
                    what: "msgstr",
                },
            ),
            (b"msgctxt \"a\"\n", Error::Incomplete { line: 1 }),
            (
                b"msgid \"a\"\nmsgstr \"b\"\n\nmsgid \"a\"\nmsgstr \"c\"\n",
                Error::Duplicate { line: 4 },
            ),
            (
                b"msgid \"\"\nmsgstr \"Content-Type: text/plain; charset=ISO-8859-1\\n\"\n",
                Error::Charset {
                    charset: "ISO-8859-1".to_owned(),
                },
            ),
        ];
        for (written, expected) in cases {
            assert_eq!(
                refused(written),
                expected,
                "{}",
                String::from_utf8_lossy(written)
            );
        }
    }

    #[test]
    fn a_template_s_placeholder_charset_and_a_bare_header_are_read() {
        let template =
            catalogue("msgid \"\"\nmsgstr \"Content-Type: text/plain; charset=CHARSET\\n\"\n");
        assert_eq!(template.entries.len(), 1);
        let bare = catalogue("msgid \"\"\nmsgstr \"Content-Type: text/plain\\n\"\n");
        assert_eq!(bare.header("Content-Type"), Some("text/plain"));
    }

    #[test]
    fn every_refusal_says_its_line() {
        let said: Vec<String> = [
            Error::Encoding { offset: 3 },
            Error::Charset {
                charset: "KOI8-R".to_owned(),
            },
            Error::Keyword {
                line: 2,
                word: "msg".to_owned(),
            },
            Error::Unquoted { line: 3 },
            Error::Escape {
                line: 4,
                sequence: 'q',
            },
            Error::EscapedEncoding { line: 5 },
            Error::Order {
                line: 6,
                what: "msgstr",
            },
            Error::Forms { line: 7 },
            Error::Incomplete { line: 8 },
            Error::Duplicate { line: 9 },
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "the catalogue is not UTF-8 at byte 3",
                "the catalogue's header declares the charset KOI8-R, and only UTF-8 is read",
                "line 2: msg is no keyword of a PO file",
                "line 3: a string is not enclosed in double quotes",
                "line 4: \\q is no escape of a PO file",
                "line 5: an escaped string is not UTF-8",
                "line 6: msgstr comes out of order",
                "line 7: the translation's forms do not match the message's",
                "line 8: the entry has no msgstr",
                "line 9: the message is defined twice",
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn arbitrary_bytes_never_panic_the_reader(written in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = read(&written);
        }

        #[test]
        fn any_text_quoted_with_its_escapes_reads_back_whole(text in "\\PC{0,40}") {
            let escaped = text.replace('\\', "\\\\").replace('"', "\\\"");
            let written = format!("msgid \"{escaped}\"\nmsgstr \"x\"\n");
            let read = read(written.as_bytes()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            proptest::prop_assert_eq!(&read.entries[0].identifier, &text);
        }
    }
}
