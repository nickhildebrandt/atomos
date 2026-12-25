// SPDX-License-Identifier: Apache-2.0

//! The signatures a signed statement of atomos's carries after its lines:
//! each a line naming its scheme, `signature ed25519`, and its armour, as
//! `ssh-keygen -Y sign` writes one (decision 0067). An update's manifest
//! and an approval of the velocity brake (decision 0097) are written so,
//! and read by this one reader: which schemes a reader requires, and of
//! whom, is its own to say, and a scheme added -- a second signature beside
//! the first, as the signature standard's phase 2 adds one -- is a variant
//! more here, read as the others are.

use super::{Error, Signature};

/// The line a signature's armour ends with.
const ARMOUR_ENDS: &str = "-----END SSH SIGNATURE-----\n";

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
            let scheme = heading.strip_prefix("signature ").ok_or_else(refused)?;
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
}

impl std::fmt::Display for Schemed {
    /// Its line, then its armour.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ed25519(signature) => writeln!(formatter, "signature ed25519\n{signature}"),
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

    /// Verifies: REQ-SIGN-91. Technique: boundary. Oracle: specification.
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
