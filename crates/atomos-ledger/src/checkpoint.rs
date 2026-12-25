// SPDX-License-Identifier: Apache-2.0

//! A log's checkpoint, as C2SP's tlog-checkpoint has it
//! (<https://c2sp.org/tlog-checkpoint>): a signed note whose text is the
//! log's origin, its tree's size in decimal and its root in base64, each on
//! a line of its own.
//!
//! Two extension lines follow, each where it applies and in this order:
//! `anchored <count>`, the count its anchor in the TPM is asked to reach
//! ([`crate::anchor`]), written ahead of the TPM as the brake's ledger
//! records it (decision 0097); and `pruned <minimum>`, the index below which
//! the writer pruned the log's entries ([`crate::log`]), so that an entry
//! gone above it is lost, never taken for pruned. tlog-checkpoint calls
//! extension lines opaque and does not recommend them, since a monitor
//! cannot audit them and its ML-DSA-44 cosignatures do not cover them;
//! these are the writer's own records and covered by its own signature,
//! which signs the text whole. No other extension line is read.
//!
//! A checkpoint is the word for what a log signs over its tree; the TPM's
//! confidentiality primitive is a seal (decision 0065), and is no word of
//! this crate's.

use atomos_cryptography::base64;

use crate::{
    decimal,
    hash::Hash,
    key::{Refused, Signer, Verifier},
    note::{self, Note, Signature},
};

/// The anchor's extension line's word.
const ANCHORED: &str = "anchored";

/// The pruned minimum's extension line's word.
const PRUNED: &str = "pruned";

/// A log's tree head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    /// The log's name, the first line.
    pub origin: String,
    /// How many leaves its tree has.
    pub size: u64,
    /// Its tree's root.
    pub root: Hash,
    /// The count the log's anchor is asked to reach, where it is anchored.
    pub anchored: Option<u64>,
    /// The index below which its writer pruned the entries, where it
    /// pruned any: at most its size.
    pub pruned: Option<u64>,
}

impl Checkpoint {
    /// Its note's text.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = format!(
            "{}\n{}\n{}\n",
            self.origin,
            self.size,
            base64::encode(&self.root)
        );
        for (word, count) in [(ANCHORED, self.anchored), (PRUNED, self.pruned)] {
            if let Some(count) = count {
                text.push_str(word);
                text.push(' ');
                text.push_str(&count.to_string());
                text.push('\n');
            }
        }
        text
    }

    /// The checkpoint, signed by `signer`, as a note.
    ///
    /// # Errors
    ///
    /// [`Refused`], where the signer does not sign.
    pub fn signed(&self, signer: &mut impl Signer) -> Result<String, Refused> {
        let text = self.text();
        let signature = signer.sign(text.as_bytes())?;
        Ok(Note {
            text,
            signatures: vec![Signature {
                name: signer.name().to_owned(),
                id: note::id(signer.name(), &signer.key()),
                signature,
            }],
        }
        .write())
    }
}

/// Why a text is no checkpoint, or a note no checkpoint a reader trusts.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The note does not read.
    #[error("the checkpoint is no signed note")]
    Note(#[source] note::Error),
    /// A line is not what tlog-checkpoint writes there.
    #[error("the checkpoint's line {line:?} is not its {what}")]
    Line {
        /// The line.
        line: String,
        /// What it should be.
        what: &'static str,
    },
    /// An extension line atomos does not write.
    #[error("the checkpoint's extension line {line:?} is not one atomos writes")]
    Extension {
        /// The line.
        line: String,
    },
    /// A trusted key's signature does not verify.
    #[error("the signature of {name} over the checkpoint does not verify")]
    Forged {
        /// The key's name.
        name: String,
    },
    /// No trusted key signed it.
    #[error("no key the reader trusts signed the checkpoint")]
    Untrusted,
    /// It is another log's.
    #[error("the checkpoint is of the log {found}, not of {expected}")]
    Origin {
        /// Its origin.
        found: String,
        /// The one expected.
        expected: String,
    },
}

/// The checkpoint a note's `text` is: three lines, and the extension lines
/// atomos writes, each once and in its order, the pruned minimum at most
/// the size.
///
/// # Errors
///
/// [`Error::Line`] where a line is not what tlog-checkpoint writes there,
/// and [`Error::Extension`] where an extension line is not atomos's.
pub fn read(text: &str) -> Result<Checkpoint, Error> {
    let body = text.strip_suffix('\n').ok_or_else(|| Error::Line {
        line: text.to_owned(),
        what: "text, ending in a newline",
    })?;
    let mut lines = body.split('\n');
    let mut next = |what: &'static str| {
        lines
            .next()
            .filter(|line| !line.is_empty())
            .ok_or_else(|| Error::Line {
                line: String::new(),
                what,
            })
    };
    let origin = next("origin")?;
    if !note::named(origin) {
        return Err(Error::Line {
            line: origin.to_owned(),
            what: "origin",
        });
    }
    let size = next("size")?;
    let size = decimal::read(size).ok_or_else(|| Error::Line {
        line: size.to_owned(),
        what: "size, in decimal",
    })?;
    let root = next("root")?;
    let root = base64::decode(root)
        .ok()
        .filter(|bytes| base64::encode(bytes) == root)
        .and_then(|bytes| <Hash>::try_from(bytes.as_slice()).ok())
        .ok_or_else(|| Error::Line {
            line: root.to_owned(),
            what: "root, 32 bytes in base64",
        })?;
    let (mut anchored, mut pruned) = (None, None);
    // Each word once, in the order atomos writes them: a word found takes
    // those before it away.
    let mut words = [ANCHORED, PRUNED].into_iter();
    for line in lines {
        let refused = || Error::Extension {
            line: line.to_owned(),
        };
        let (word, count) = line.split_once(' ').ok_or_else(refused)?;
        let count = decimal::read(count).ok_or_else(refused)?;
        match words.find(|written| *written == word) {
            Some(ANCHORED) => anchored = Some(count),
            Some(_) if count <= size => pruned = Some(count),
            Some(_) | None => return Err(refused()),
        }
    }
    Ok(Checkpoint {
        origin: origin.to_owned(),
        size,
        root,
        anchored,
        pruned,
    })
}

/// The checkpoint of the log `origin` that the signed note `note` holds,
/// trusted as signed-note says: a signature by a key of `trusted` -- known
/// by its name and ID together -- must verify, a signature by any other is
/// passed over, and one at least must be by a trusted key.
///
/// # Errors
///
/// [`Error::Note`] where the note does not read, [`Error::Forged`] where a
/// trusted key's signature does not verify, [`Error::Untrusted`] where none
/// is by a trusted key, [`Error::Origin`] where it is another log's, and
/// [`read`]'s errors.
pub fn verified(note: &str, origin: &str, trusted: &[Verifier]) -> Result<Checkpoint, Error> {
    let note = note::read(note).map_err(Error::Note)?;
    let mut verified = false;
    for line in &note.signatures {
        let Some(key) = trusted
            .iter()
            .find(|key| key.name() == line.name && key.id() == line.id)
        else {
            continue;
        };
        if !key.verify(note.text.as_bytes(), &line.signature) {
            return Err(Error::Forged {
                name: line.name.clone(),
            });
        }
        verified = true;
    }
    if !verified {
        return Err(Error::Untrusted);
    }
    let checkpoint = read(&note.text)?;
    if checkpoint.origin != origin {
        return Err(Error::Origin {
            found: checkpoint.origin,
            expected: origin.to_owned(),
        });
    }
    Ok(checkpoint)
}

#[cfg(test)]
mod tests {
    use super::{Checkpoint, Error, read};

    /// tlog-checkpoint's own example's text.
    const EXAMPLE: &str =
        "example.com/behind-the-sofa\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n";

    #[test]
    fn tlog_checkpoint_s_example_reads_and_is_written_back() {
        let checkpoint = read(EXAMPLE).expect("the specification's example");
        assert_eq!(checkpoint.origin, "example.com/behind-the-sofa");
        assert_eq!(checkpoint.size, 20_852_163);
        assert_eq!(
            atomos_hexadecimal::encode(checkpoint.root),
            "0ac5186a91863e8e1d90c808014aa89bf5da8e3ee1d9f07630f0378f68f1ab62"
        );
        assert_eq!(checkpoint.anchored, None);
        assert_eq!(checkpoint.text(), EXAMPLE);
    }

    #[test]
    fn an_anchored_checkpoint_carries_its_count_on_the_line_after_the_root() {
        let checkpoint = Checkpoint {
            anchored: Some(41),
            ..read(EXAMPLE).expect("the example")
        };
        assert_eq!(checkpoint.text(), format!("{EXAMPLE}anchored 41\n"));
        assert_eq!(read(&checkpoint.text()), Ok(checkpoint.clone()));
        let pruned = Checkpoint {
            pruned: Some(512),
            ..checkpoint
        };
        assert_eq!(pruned.text(), format!("{EXAMPLE}anchored 41\npruned 512\n"));
        assert_eq!(read(&pruned.text()), Ok(pruned.clone()));
        let unanchored = Checkpoint {
            anchored: None,
            ..pruned
        };
        assert_eq!(unanchored.text(), format!("{EXAMPLE}pruned 512\n"));
        assert_eq!(read(&unanchored.text()), Ok(unanchored));
    }

    #[test]
    fn a_text_in_any_other_form_is_refused_with_its_line() {
        let line = |line: &str, what| {
            Err(Error::Line {
                line: line.to_owned(),
                what,
            })
        };
        let root = "CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=";
        for (text, refused) in [
            (
                "a\n1\nroot".to_owned(),
                line("a\n1\nroot", "text, ending in a newline"),
            ),
            ("\n1\nx\n".to_owned(), line("", "origin")),
            ("a b\n1\nx\n".to_owned(), line("a b", "origin")),
            ("a\n".to_owned(), line("", "size")),
            ("a\n01\nx\n".to_owned(), line("01", "size, in decimal")),
            ("a\n-1\nx\n".to_owned(), line("-1", "size, in decimal")),
            ("a\n1\n".to_owned(), line("", "root")),
            (
                "a\n1\nAAAA\n".to_owned(),
                line("AAAA", "root, 32 bytes in base64"),
            ),
            (
                format!("a\n1\n{}\n", &root[..43]),
                line(&root[..43], "root, 32 bytes in base64"),
            ),
        ] {
            assert_eq!(read(&text), refused, "{text:?}");
        }
        for extension in ["anchored", "anchored 01", "anchored -1", "witness x", ""] {
            assert_eq!(
                read(&format!("a\n1\n{root}\n{extension}\n")),
                Err(Error::Extension {
                    line: extension.to_owned()
                })
            );
        }
        // Twice, out of order, or a minimum beyond the size.
        for (lines, refused) in [
            ("anchored 1\nanchored 2", "anchored 2"),
            ("pruned 1\npruned 1", "pruned 1"),
            ("pruned 1\nanchored 1", "anchored 1"),
            ("pruned 2", "pruned 2"),
            ("pruned 01", "pruned 01"),
        ] {
            assert_eq!(
                read(&format!("a\n1\n{root}\n{lines}\n")),
                Err(Error::Extension {
                    line: refused.to_owned()
                }),
                "{lines}"
            );
        }
        assert_eq!(
            read(&format!("a\n1\n{root}\npruned 1\n")).map(|checkpoint| checkpoint.pruned),
            Ok(Some(1))
        );
    }
}
