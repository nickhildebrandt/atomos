// SPDX-License-Identifier: Apache-2.0

//! A signed note, as C2SP's signed-note has it
//! (<https://c2sp.org/signed-note>): a text ending in a newline, a blank
//! line, and one or more signature lines -- an em dash, a space, the key's
//! name, a space, and in base64 the key's four-byte ID followed by its
//! signature over the text.
//!
//! Read strictly, in the one form a writer writes: valid UTF-8 with no
//! control character but the newline, base64 canonical and padded, a name
//! with no space and no `+`. A note of more than [`SIGNATURES`] signature
//! lines or [`LENGTH`] bytes is refused before it is read.

use atomos_cryptography::base64;

/// What opens a signature line: an em dash (U+2014) and a space.
pub const DASH: &str = "\u{2014} ";

/// The most signature lines a note may carry: the sixteen signed-note asks
/// every verifier to take, and as many again for the witnesses to come.
pub const SIGNATURES: usize = 32;

/// The longest note read: 32 signatures of RFC 10073's composite, 4731
/// bytes each, in base64, with room for the text.
pub const LENGTH: usize = 256 * 1024;

/// A signature line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// The name of the key that signed.
    pub name: String,
    /// The key's ID: the first four bytes of the SHA-256 over its name, a
    /// newline, its signature type and its public key ([`id`]).
    pub id: u32,
    /// The signature over the note's text.
    pub signature: Vec<u8>,
}

/// A note: its text, and its signature lines in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    /// The text, with its last newline and without the blank line after it.
    pub text: String,
    /// Its signatures.
    pub signatures: Vec<Signature>,
}

impl Note {
    /// The note, as signed-note writes it.
    #[must_use]
    pub fn write(&self) -> String {
        let mut note = self.text.clone();
        note.push('\n');
        for line in &self.signatures {
            let mut bytes = line.id.to_be_bytes().to_vec();
            bytes.extend_from_slice(&line.signature);
            for part in [DASH, &line.name, " ", &base64::encode(&bytes), "\n"] {
                note.push_str(part);
            }
        }
        note
    }
}

/// A key's ID, as signed-note recommends it: the first four bytes, big
/// endian, of `SHA-256(name || 0x0A || key)`, `key` the signature type
/// followed by the public key.
#[must_use]
pub fn id(name: &str, key: &[u8]) -> u32 {
    let mut bytes = name.as_bytes().to_vec();
    bytes.push(b'\n');
    bytes.extend_from_slice(key);
    let digest = atomos_cryptography::digest::standard(
        atomos_cryptography::digest::Standard::SignedNoteKeyId,
        &bytes,
    );
    u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
}

/// Whether `name` may name a key: not empty, and no space or `+` in it.
#[must_use]
pub fn named(name: &str) -> bool {
    !name.is_empty()
        && !name
            .chars()
            .any(|letter| letter.is_whitespace() || letter == '+')
}

atomos_error::error! {
    /// Why a text is not a signed note.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It is longer than a note may be.
        #[error("the note has {bytes} bytes, more than the {LENGTH} a note may have")]
        Long {
            /// How many bytes it has.
            bytes: usize,
        },
        /// It holds a control character other than the newline.
        #[error("the note holds the control character {character:#04x}")]
        Control {
            /// The character.
            character: u32,
        },
        /// It has no blank line between its text and its signatures, or a text
        /// that does not end in a newline.
        #[error("the note has no blank line before its signatures")]
        Unsigned,
        /// A signature line is not of the form `— <name> <base64>`.
        #[error("the signature line {line:?} is not an em dash, a name and base64")]
        Line {
            /// The line.
            line: String,
        },
        /// It has more signature lines than a note may have.
        #[error("the note has {lines} signature lines, more than the {SIGNATURES} it may have")]
        Signatures {
            /// How many it has.
            lines: usize,
        },
    }
}

/// The signed note `note`.
///
/// # Errors
///
/// [`Error::Long`] where it is longer than [`LENGTH`], [`Error::Control`]
/// where it holds a control character but the newline, [`Error::Unsigned`]
/// where no blank line parts a text from signatures, [`Error::Line`] where a
/// signature line is not one, and [`Error::Signatures`] where there are
/// more than [`SIGNATURES`].
pub fn read(note: &str) -> Result<Note, Error> {
    if note.len() > LENGTH {
        return Err(Error::Long { bytes: note.len() });
    }
    if let Some(character) = note
        .chars()
        .find(|letter| letter.is_control() && *letter != '\n')
    {
        return Err(Error::Control {
            character: u32::from(character),
        });
    }
    // The text is parted from the signatures by the last empty line.
    let parting = note.rfind("\n\n").ok_or(Error::Unsigned)?;
    let (text, rest) = (&note[..=parting], &note[parting + 2..]);
    // `rest` holds no empty line, as `parting` is the last: it is lines.
    let lines = rest.strip_suffix('\n').ok_or(Error::Unsigned)?;
    let lines: Vec<&str> = lines.split('\n').collect();
    if lines.len() > SIGNATURES {
        return Err(Error::Signatures { lines: lines.len() });
    }
    let signatures = lines
        .into_iter()
        .map(|line| {
            let refused = || Error::Line {
                line: line.to_owned(),
            };
            let (name, encoded) = line
                .strip_prefix(DASH)
                .and_then(|line| line.split_once(' '))
                .filter(|(name, _)| named(name))
                .ok_or_else(refused)?;
            let bytes = base64::decode(encoded)
                .ok()
                .filter(|bytes| bytes.len() > 4)
                .ok_or_else(refused)?;
            let (id, signature) = bytes.split_at(4);
            Ok(Signature {
                name: name.to_owned(),
                id: u32::from_be_bytes([id[0], id[1], id[2], id[3]]),
                signature: signature.to_vec(),
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(Note {
        text: text.to_owned(),
        signatures,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{DASH, Error, LENGTH, Note, SIGNATURES, Signature, id, named, read};

    /// signed-note's own example, its verifier key
    /// `example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k`.
    const EXAMPLE: &str = "This is an example message.\n\n\u{2014} example.com/foo \
         Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=\n";

    #[test]
    fn signed_note_s_example_reads_with_the_key_id_its_verifier_key_names() {
        let note = read(EXAMPLE).expect("the specification's example");
        assert_eq!(note.text, "This is an example message.\n");
        assert_eq!(note.signatures.len(), 1);
        assert_eq!(note.signatures[0].name, "example.com/foo");
        assert_eq!(note.signatures[0].id, 0x530d_903a);
        assert_eq!(note.signatures[0].signature.len(), 64);
        // The ID the specification derives from the key: its type 0x01 and
        // the Ed25519 public key behind it in the verifier key.
        let key =
            atomos_cryptography::base64::decode("AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k")
                .expect("base64");
        assert_eq!(id("example.com/foo", &key), 0x530d_903a);
        assert_eq!(note.write(), EXAMPLE);
    }

    #[test]
    fn the_text_is_parted_from_the_signatures_by_the_last_blank_line() {
        let note = read(&format!(
            "one\n\ntwo\n\n{DASH}a AAAAAAE=\n{DASH}b AAAAAQI=\n"
        ))
        .expect("a note");
        assert_eq!(note.text, "one\n\ntwo\n");
        assert_eq!(
            note.signatures,
            [
                Signature {
                    name: "a".to_owned(),
                    id: 0,
                    signature: vec![1],
                },
                Signature {
                    name: "b".to_owned(),
                    id: 1,
                    signature: vec![2],
                },
            ]
        );
    }

    #[test]
    fn a_note_in_any_other_form_is_refused_with_what_is_wrong() {
        let line = |line: &str| Error::Line {
            line: line.to_owned(),
        };
        for (note, refused) in [
            ("text\n".to_owned(), Error::Unsigned),
            ("text\n\n".to_owned(), Error::Unsigned),
            (format!("text\n\n{DASH}a AAAAAAE="), Error::Unsigned),
            ("text\r\n\n".to_owned(), Error::Control { character: 0x0d }),
            ("text\n\n- a AAAAAAE=\n".to_owned(), line("- a AAAAAAE=")),
            (
                format!("text\n\n{DASH}a+b AAAAAAE=\n"),
                line(&format!("{DASH}a+b AAAAAAE=")),
            ),
            (
                format!("text\n\n{DASH} AAAAAAE=\n"),
                line(&format!("{DASH} AAAAAAE=")),
            ),
            (
                format!("text\n\n{DASH}a AAAAAA==\n"),
                line(&format!("{DASH}a AAAAAA==")),
            ),
            // Bits a writer leaves zero, set: no canonical base64.
            (
                format!("text\n\n{DASH}a AAAAAAF=\n"),
                line(&format!("{DASH}a AAAAAAF=")),
            ),
            (
                format!("text\n\n{DASH}a AAAAAAE\n"),
                line(&format!("{DASH}a AAAAAAE")),
            ),
            (
                format!("text\n\n{DASH}a AAAAAAE= \n"),
                line(&format!("{DASH}a AAAAAAE= ")),
            ),
            (format!("text\n\n{DASH}a AAAAAAE=\n\n"), Error::Unsigned),
        ] {
            assert_eq!(read(&note), Err(refused), "{note:?}");
        }
        let many = format!(
            "text\n\n{}",
            format!("{DASH}a AAAAAAE=\n").repeat(SIGNATURES + 1)
        );
        assert_eq!(
            read(&many),
            Err(Error::Signatures {
                lines: SIGNATURES + 1
            })
        );
        let long = "a".repeat(LENGTH + 1);
        assert_eq!(read(&long), Err(Error::Long { bytes: LENGTH + 1 }));
    }

    #[test]
    fn a_name_is_never_empty_and_holds_no_space_and_no_plus() {
        assert!(named("example.com/log"));
        for name in ["", "a b", "a+b", "a\u{a0}b"] {
            assert!(!named(name), "{name:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_note_written_reads_back_as_itself(
            text in "([a-z0-9 ./]{1,20}\n){1,4}",
            signatures in proptest::collection::vec(
                ("[a-z0-9./]{1,12}", any::<u32>(), proptest::collection::vec(any::<u8>(), 1..80)),
                1..4,
            ),
        ) {
            let note = Note {
                text,
                signatures: signatures
                    .into_iter()
                    .map(|(name, id, signature)| Signature { name, id, signature })
                    .collect(),
            };
            prop_assert_eq!(read(&note.write()), Ok(note));
        }
    }
}
