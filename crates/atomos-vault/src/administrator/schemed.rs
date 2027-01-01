// SPDX-License-Identifier: Apache-2.0

//! The signatures a signed statement of atomos's carries after its lines:
//! each a line naming its scheme, then the signature as its scheme writes
//! it -- `signature ed25519` and its armour, as `ssh-keygen -Y sign` writes
//! one (decision 0067), or `signature composite` and RFC 10073's composite
//! signature's raw bytes in base64 on one line, its context the namespace
//! of the statement's kind (decision 0353 items 1 and 4). An update's manifest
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

use atomos_cryptography::signature::{self as composite, Namespace};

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
    /// RFC 10073's composite, ML-DSA-87 with ECDSA P-384 (roadmap M4.16,
    /// decision 0353): `signature composite`, then its raw bytes in base64
    /// on one line (decision 0353 item 4). It names no signer: a reader
    /// verifies it against the key it requires ([`Self::verifies`]).
    Composite(composite::Signature),
}

impl Schemed {
    /// The word its line names its scheme with.
    #[must_use]
    pub fn scheme(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => "ed25519",
            Self::Composite(_) => "composite",
        }
    }

    /// Whether this is a composite signature by `key` over `statement`
    /// under `namespace`, the context of the statement's kind: the one
    /// verification of the composite scheme, both its halves required. An
    /// Ed25519 signature is no composite signature and verifies here never.
    #[must_use]
    pub fn verifies(
        &self,
        key: &composite::PublicKey,
        namespace: Namespace,
        statement: &[u8],
    ) -> bool {
        match self {
            Self::Composite(signature) => key.verify(namespace, statement, signature.as_bytes()),
            Self::Ed25519(_) => false,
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
            let ends = match scheme {
                "ed25519" => rest
                    .find(ARMOUR_ENDS)
                    .map(|at| at + ARMOUR_ENDS.len())
                    .ok_or_else(refused)?,
                "composite" => rest
                    .find('\n')
                    .map(|at| at + 1)
                    .ok_or(Malformed::Line { line: number + 1 })?,
                _ => return Err(Malformed::Scheme { line: number }),
            };
            let written = &rest[..ends];
            signatures.push(match scheme {
                "ed25519" => Signature::read(written)
                    .map(Self::Ed25519)
                    .map_err(Malformed::Signature)?,
                _ => composite::Signature::read_text(&written[..written.len() - 1])
                    .map(Self::Composite)
                    .map_err(|_| Malformed::Composite { line: number + 1 })?,
            });
            number += 1 + written.lines().count();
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
            Self::Composite(signature) => {
                writeln!(formatter, "{MARK}composite\n{}", signature.to_text())
            }
        }
    }
}

atomos_error::error! {
    /// Why the signatures after a statement do not read.
    #[derive(Debug)]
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
        /// A composite signature's line that is not its bytes in base64, of a
        /// composite signature's length.
        #[error(
            "line {line} is not a composite signature: its bytes, {} to {}, in base64 on one line",
            composite::SIGNATURE_MIN,
            composite::SIGNATURE_MAX
        )]
        Composite {
            /// Its number, from one.
            line: usize,
        },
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
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::signature::Namespace;

    use super::{Malformed, Schemed};
    use crate::administrator::{PrivateKey, Signature};

    fn signed(text: &str) -> String {
        let key = PrivateKey::generate().expect("a key");
        let signature = Signature::made(&key, "atomos-test", text.as_bytes()).expect("signed");
        Schemed::Ed25519(signature).to_string()
    }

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

    /// The composite signature of the seed of `byte`'s key over `text`,
    /// under the ledger's namespace, as its lines write it.
    fn composite(byte: u8, text: &str) -> (Schemed, atomos_cryptography::signature::PublicKey) {
        let key = atomos_cryptography::signature::SigningKey::from_seed(
            &atomos_secret::SecretBox::new(Box::new([byte; 32])),
        )
        .expect("a key");
        let signature = key
            .sign(Namespace::Ledger, text.as_bytes())
            .expect("signed");
        (Schemed::Composite(signature), key.public())
    }

    /// Verifies: REQ-SIGN-93. Technique: state (round trip), partition.
    /// Oracle: decision 0353 item 4 -- a composite signature is the line
    /// `signature composite` and its bytes in base64 on one line, read
    /// back by the one reader beside an Ed25519 one, and verified by the
    /// key it is required of, under its statement's namespace alone.
    #[test]
    fn a_composite_signature_is_its_line_and_its_base64_and_verifies_by_its_key_alone() {
        let (one, key) = composite(2, "one");
        let written = one.to_string();
        let lines: Vec<&str> = written.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], "signature composite");
        let Schemed::Composite(signature) = &one else {
            panic!("a composite signature");
        };
        assert_eq!(lines[1], signature.to_text());
        let text = format!("{written}{}", signed("two"));
        let read = Schemed::read(&text, 3).expect("it reads");
        let schemes: Vec<&str> = read.iter().map(Schemed::scheme).collect();
        assert_eq!(schemes, ["composite", "ed25519"]);
        let again: String = read.iter().map(ToString::to_string).collect();
        assert_eq!(again, text);
        assert!(read[0].verifies(&key, Namespace::Ledger, b"one"));
        assert!(!read[0].verifies(&key, Namespace::Ledger, b"two"));
        assert!(!read[0].verifies(&key, Namespace::ReleaseIndex, b"one"));
        let (_, other) = composite(3, "one");
        assert!(!read[0].verifies(&other, Namespace::Ledger, b"one"));
        // An Ed25519 signature is no composite one, by any key.
        assert!(!read[1].verifies(&key, Namespace::Ledger, b"two"));
        // Held apart from its statement as every signature is.
        let statement = format!("lines\n{written}");
        let apart = Schemed::separated(statement.as_bytes(), written.len()).expect("held apart");
        assert_eq!(apart.statement, b"lines\n");
        assert!(apart.signatures[0].verifies(&key, Namespace::Ledger, b"one"));
    }

    /// Verifies: REQ-SIGN-93. Technique: partition. Oracle: decision 0353
    /// item 4 -- a composite line that is not a signature's bytes in
    /// base64, padded, on one line ended, is refused at its line.
    #[test]
    fn a_composite_line_that_is_no_signature_is_refused_at_its_line() {
        let (one, _) = composite(2, "one");
        let written = one.to_string();
        let encoded = written.lines().nth(1).expect("its bytes").to_owned();
        for (text, line) in [
            ("signature composite\n".to_owned(), 7),
            ("signature composite".to_owned(), 6),
            (format!("signature composite\n{encoded}"), 7),
            (format!("signature composite\n{}\n", &encoded[1..]), 7),
            (format!("signature composite\n {encoded}\n"), 7),
            ("signature composite\nAAAA\n".to_owned(), 7),
        ] {
            match Schemed::read(&text, 6) {
                Err(Malformed::Composite { line: at } | Malformed::Line { line: at }) => {
                    assert_eq!(at, line, "{text:?}");
                }
                other => panic!("{text:?} read as {other:?}"),
            }
        }
        let said = atomos_error::said(&Malformed::Composite { line: 7 });
        assert!(
            said.starts_with("line 7 is not a composite signature"),
            "{said}"
        );
    }

    #[test]
    fn nothing_after_a_statement_reads_as_no_signature() {
        assert!(Schemed::read("", 7).expect("it reads").is_empty());
    }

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
