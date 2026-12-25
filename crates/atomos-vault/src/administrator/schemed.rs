// SPDX-License-Identifier: Apache-2.0

//! The signatures a signed statement of atomos's carries after its lines:
//! each a line naming its scheme, `signature ed25519`, and its armour, as
//! `ssh-keygen -Y sign` writes one (decision 0067). An update's manifest
//! and an approval of the velocity brake (decision 0097) are written so,
//! and read by this one reader: which schemes a reader requires, and of
//! whom, is its own to say, and a scheme added -- a second signature beside
//! the first, as the signature standard's phase 2 adds one -- is a variant
//! more here, read as the others are.
//!
//! A signed statement can be held apart from its signatures before any
//! line of it is read ([`Schemed::separated`]): its signatures begin at the
//! first line that begins as a signature's does, [`MARK`], which no line of
//! a statement atomos writes begins with, and they are bounded by a length
//! of their own. What is checked is then the statement's raw bytes, and a
//! reader of its lines is given only bytes a signature held over -- the
//! order verify, then parse, in which an update's manifest is read
//! (REQ-SIGN-215). A statement altered to hold such a line earlier is split
//! there, and the signature then holds over nothing that was signed.

use super::{Error, Signature};

/// The line a signature's armour ends with.
const ARMOUR_ENDS: &str = "-----END SSH SIGNATURE-----\n";

/// What the line that begins a signature begins with, its scheme after it:
/// the mark a statement's signatures are split off by.
pub const MARK: &str = "signature ";

/// A signed statement's bytes and the signatures after them, held apart by
/// [`Schemed::separated`]: the statement as raw bytes, no line of it read.
#[derive(Debug, Clone)]
pub struct Separated<'a> {
    /// Everything before the first signature: what the signatures are over.
    pub statement: &'a [u8],
    /// The signatures, in the order written: none where nothing begins one.
    pub signatures: Vec<Schemed>,
}

/// One signature of a statement, of its scheme.
#[derive(Debug, Clone)]
pub enum Schemed {
    /// Ed25519, as OpenSSH signs (`SSHSIG`): `signature ed25519`.
    Ed25519(Signature),
}

impl Schemed {
    /// The word its line names its scheme with.
    #[must_use]
    pub fn scheme(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => "ed25519",
        }
    }

    /// The signatures `text` holds, its first line the statement's line
    /// `first`: each a line `signature <scheme>`, and its armour to the line
    /// that ends it. Nothing but signatures, and none at all, reads as none.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for what is not a signature where one was to begin, of
    /// a scheme atomos does not know, or whose armour does not read.
    pub fn read(mut text: &str, first: usize) -> Result<Vec<Self>, Malformed> {
        let mut number = first;
        let mut signatures = Vec::new();
        while !text.is_empty() {
            let refused = || Malformed::Line { line: number };
            let (heading, rest) = text.split_once('\n').ok_or_else(refused)?;
            let scheme = heading.strip_prefix(MARK).ok_or_else(refused)?;
            let ends = rest
                .find(ARMOUR_ENDS)
                .map(|at| at + ARMOUR_ENDS.len())
                .ok_or_else(refused)?;
            let armour = &rest[..ends];
            signatures.push(match scheme {
                "ed25519" => Signature::read(armour)
                    .map(Self::Ed25519)
                    .map_err(Malformed::Signature)?,
                _ => return Err(Malformed::Scheme { line: number }),
            });
            number += 1 + armour.lines().count();
            text = &rest[ends..];
        }
        Ok(signatures)
    }

    /// The statement `bytes` hold apart from the signatures after it, which
    /// begin at the first line that begins with [`MARK`] and are at most
    /// `largest` bytes: a split by that mark alone, which reads no line of
    /// the statement, so that its signatures are checked over its raw bytes
    /// before anything parses them. Bytes in which no line begins a
    /// signature are a statement with none.
    ///
    /// # Errors
    ///
    /// [`Malformed::Long`] for signatures longer than `largest`,
    /// [`Malformed::Text`] for ones that are not text, and what [`read`]
    /// refuses of them.
    ///
    /// [`read`]: Self::read
    pub fn separated(bytes: &[u8], largest: usize) -> Result<Separated<'_>, Malformed> {
        let mark = MARK.as_bytes();
        let begins = if bytes.starts_with(mark) {
            0
        } else {
            bytes
                .windows(mark.len() + 1)
                .position(|window| window.first() == Some(&b'\n') && window.ends_with(mark))
                .map_or(bytes.len(), |at| at + 1)
        };
        let (statement, signatures) = bytes.split_at(begins);
        if signatures.len() > largest {
            return Err(Malformed::Long {
                bytes: signatures.len(),
                largest,
            });
        }
        let first = statement.split(|byte| *byte == b'\n').count();
        let text = std::str::from_utf8(signatures).map_err(|_| Malformed::Text { line: first })?;
        Ok(Separated {
            statement,
            signatures: Self::read(text, first)?,
        })
    }
}

impl std::fmt::Display for Schemed {
    /// Its line, then its armour.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ed25519(signature) => writeln!(formatter, "{MARK}ed25519\n{signature}"),
        }
    }
}

/// Why the signatures after a statement do not read.
#[derive(Debug, thiserror::Error)]
pub enum Malformed {
    /// A line where a signature was to begin that does not begin one, or an
    /// armour that does not end.
    #[error("line {line} is not a signature, `signature <scheme>` and its armour")]
    Line {
        /// Its number, from one.
        line: usize,
    },
    /// A signature whose armour does not read.
    #[error("a signature does not read")]
    Signature(#[source] Error),
    /// A signature of a scheme no atomos signs with.
    #[error("line {line} names a scheme of signing atomos does not know")]
    Scheme {
        /// Its number, from one.
        line: usize,
    },
    /// Signatures longer than their bound, which nothing reads.
    #[error("the signatures are {bytes} bytes, and are read only up to {largest}")]
    Long {
        /// How long they are.
        bytes: usize,
        /// Their bound.
        largest: usize,
    },
    /// Signatures that are not text.
    #[error("the signatures from line {line} on are not text")]
    Text {
        /// The line they begin on, from one.
        line: usize,
    },
}

#[cfg(test)]
mod tests {
    use super::{Malformed, Schemed};
    use crate::administrator::{PrivateKey, Signature};

    fn signed(text: &str) -> String {
        let key = PrivateKey::generate().expect("a key");
        let signature = Signature::made(&key, "atomos-test", text.as_bytes()).expect("signed");
        Schemed::Ed25519(signature).to_string()
    }

    /// Verifies: REQ-SIGN-103, REQ-SIGN-91. Technique: partition. Oracle: relation.
    #[test]
    fn signatures_read_back_as_they_were_written_each_by_its_scheme() {
        let text = format!("{}{}", signed("one"), signed("two"));
        let read = Schemed::read(&text, 3).expect("it reads");
        assert_eq!(read.len(), 2);
        assert!(read.iter().all(|signature| signature.scheme() == "ed25519"));
        let again: String = read.iter().map(ToString::to_string).collect();
        assert_eq!(again, text);
        let [Schemed::Ed25519(first), _] = read.as_slice() else {
            panic!("two signatures");
        };
        first.verify("atomos-test", b"one").expect("over its text");
    }

    /// Verifies: REQ-SIGN-215. Technique: partition, boundary. Oracle: specification.
    /// A statement is held apart from its signatures by the first line that
    /// begins one, none of its own lines read -- bytes of any kind -- and the
    /// signatures within their bound alone are read.
    #[test]
    fn a_statement_is_held_apart_from_its_signatures_by_the_mark_alone() {
        let statement: &[u8] = b"lines\n\xffof any bytes\n";
        let one = signed("one");
        let bytes = [statement, one.as_bytes()].concat();
        let separated = Schemed::separated(&bytes, one.len()).expect("held apart");
        assert_eq!(separated.statement, statement);
        assert_eq!(separated.signatures.len(), 1);
        // A byte past the bound: refused, none of them read.
        match Schemed::separated(&bytes, one.len() - 1) {
            Err(Malformed::Long { bytes, largest }) => {
                assert_eq!((bytes, largest), (one.len(), one.len() - 1));
            }
            other => panic!("read as {other:?}"),
        }
        // No line that begins a signature: a statement of every byte, and
        // none; a mark within a line begins none.
        for unsigned in [statement, b"a signature ed25519\n".as_slice()] {
            let separated = Schemed::separated(unsigned, 0).expect("none");
            assert_eq!(separated.statement, unsigned);
            assert!(separated.signatures.is_empty());
        }
        // The first line that begins one, the very first too.
        let first = Schemed::separated(one.as_bytes(), one.len()).expect("held apart");
        assert_eq!(first.statement, b"");
        assert_eq!(first.signatures.len(), 1);
        // Signatures that are not text, refused at the line they begin on.
        let broken = [bytes.as_slice(), b"\xff"].concat();
        match Schemed::separated(&broken, broken.len()) {
            Err(error @ Malformed::Text { line: 3 }) => {
                let said = atomos_error::said(&error);
                assert!(said.contains("line 3"), "{said}");
            }
            other => panic!("read as {other:?}"),
        }
        // What follows them is read as they are: refused at its line.
        let after = format!("{one}something else\n");
        let lines = one.lines().count();
        assert!(matches!(
            Schemed::separated(after.as_bytes(), after.len()),
            Err(Malformed::Line { line }) if line == lines + 1
        ));
        let said = atomos_error::said(&Malformed::Long {
            bytes: 9,
            largest: 8,
        });
        assert_eq!(
            said,
            "the signatures are 9 bytes, and are read only up to 8"
        );
    }

    #[test]
    fn nothing_after_a_statement_reads_as_no_signature() {
        assert!(Schemed::read("", 7).expect("it reads").is_empty());
    }

    /// Verifies: REQ-SIGN-103. Technique: syntax. Oracle: specification.
    #[test]
    fn what_is_no_signature_is_refused_at_its_line() {
        let one = signed("one");
        let lines = one.lines().count();
        for (text, line) in [
            ("signed ed25519\n".to_owned(), 5),
            ("signature ed25519".to_owned(), 5),
            (format!("{one}something else\n"), 5 + lines),
            (one.replace("-----END SSH SIGNATURE-----\n", ""), 5),
        ] {
            match Schemed::read(&text, 5) {
                Err(Malformed::Line { line: at }) => assert_eq!(at, line, "{text:?}"),
                other => panic!("{text:?} read as {other:?}"),
            }
        }
    }

    /// Verifies: REQ-SIGN-91. Technique: partition. Oracle: specification.
    #[test]
    fn a_scheme_atomos_does_not_know_is_refused_at_its_line() {
        let text = signed("one").replace("signature ed25519", "signature rsa");
        match Schemed::read(&text, 4) {
            Err(error @ Malformed::Scheme { line: 4 }) => {
                let said = atomos_error::said(&error);
                assert!(said.contains("line 4"), "{said}");
            }
            other => panic!("read as {other:?}"),
        }
    }

    /// Verifies: REQ-SIGN-103. Technique: syntax. Oracle: specification.
    #[test]
    fn an_armour_that_does_not_read_is_refused_with_why() {
        let text = "signature ed25519\n-----BEGIN SSH SIGNATURE-----\nnot base64\n\
                    -----END SSH SIGNATURE-----\n";
        let error = Schemed::read(text, 1).expect_err("refused");
        assert!(
            matches!(error, Malformed::Signature(_)),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            atomos_error::said(&error).contains("base64"),
            "{}",
            atomos_error::said(&error)
        );
    }
}
