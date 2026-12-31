// SPDX-License-Identifier: Apache-2.0

//! A statement and its signatures: as a ledger keeps it, read, and checked.

use atomos_vault::administrator::{self, PrivateKey, PublicKey, Schemed, Signature};

use crate::statement::{Malformed, Statement};

/// The most a signed statement is, in bytes: what one entry of a ledger
/// holds -- an entry bundle of C2SP's tlog-tiles writes its length in two
/// bytes (`atomos_ledger::bundle::LONGEST`).
pub const LONGEST: usize = 65_535;

/// Why bytes are no statement, or no signed one.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Longer than a ledger's entry is.
    #[error("a statement of {length} bytes is longer than the {LONGEST} a ledger's entry holds")]
    Long {
        /// How long it is.
        length: usize,
    },
    /// Not printable ASCII and newlines, or its last line unended.
    #[error("a statement is printable ASCII, a line each, every line ended by a newline")]
    Text,
    /// A line that is not the statement's.
    #[error("line {line} of the statement is not what its form writes there")]
    Line {
        /// Its number, from one.
        line: usize,
        /// What is wrong with it, where it is a namespace or a field.
        #[source]
        why: Option<Malformed>,
    },
    /// No signature after the lines: nobody vouches for them.
    #[error("the statement carries no signature: nobody vouches for it")]
    Unsigned,
    /// The signatures after the lines do not read.
    #[error("the statement's signatures do not read")]
    Signatures(#[source] administrator::Malformed),
    /// Signatures that read, written another way than their one: indented,
    /// wrapped otherwise or with a blank line. A ledger keeps one entry for
    /// one statement and its signatures.
    #[error("the statement's signatures are not written in their one way")]
    Written,
}

/// Why a signed statement's signatures do not hold.
#[derive(Debug, thiserror::Error)]
pub enum Unverified {
    /// A signature that is not over the statement, in its namespace.
    #[error("signature {place} is not over the statement in its namespace")]
    Signature {
        /// Its place in the list, from one.
        place: usize,
        /// Why.
        #[source]
        why: administrator::Error,
    },
    /// A signature of a scheme a statement is not signed in yet: the
    /// composite of an administrator's seed (decision 0452), which roadmap
    /// M4.20 has every reader take.
    #[error(
        "signature {place} is a {scheme} signature, and a statement is signed by an \
         administrator's Ed25519 key"
    )]
    Scheme {
        /// Its place in the list, from one.
        place: usize,
        /// The scheme its line names.
        scheme: &'static str,
    },
    /// A key that signed twice: one signer counted as two.
    #[error("signature {place} is by {fingerprint}, which signed it before")]
    Twice {
        /// Its place in the list, from one.
        place: usize,
        /// The key's fingerprint.
        fingerprint: String,
    },
}

/// A statement and the signatures over it, the actor's first and each
/// further signer's after it, as a ledger keeps it.
#[derive(Debug, Clone)]
pub struct Signed {
    statement: Statement,
    signatures: Vec<Schemed>,
}

impl Signed {
    /// `statement`, signed by `key`: the actor's signature.
    ///
    /// # Errors
    ///
    /// What the key could not do.
    pub fn made(statement: Statement, key: &PrivateKey) -> Result<Self, administrator::Error> {
        let mut signed = Self {
            statement,
            signatures: Vec::new(),
        };
        signed.sign(key)?;
        Ok(signed)
    }

    /// One signature more over it, with `key`: a further signer's, where a
    /// ledger's kind asks one -- the project ledger asks none
    /// (D-20261227-1912).
    ///
    /// # Errors
    ///
    /// What the key could not do.
    pub fn sign(&mut self, key: &PrivateKey) -> Result<(), administrator::Error> {
        let signature = Signature::made(
            key,
            self.statement.namespace().word(),
            &self.statement.bytes(),
        )?;
        self.signatures.push(Schemed::Ed25519(signature));
        Ok(())
    }

    /// What is signed.
    #[must_use]
    pub fn statement(&self) -> &Statement {
        &self.statement
    }

    /// The signatures, in the order they were made.
    #[must_use]
    pub fn signatures(&self) -> &[Schemed] {
        &self.signatures
    }

    /// It written out: the statement's canonical bytes and each signature,
    /// as [`read`] reads it and a ledger keeps it.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut bytes = self.statement.bytes();
        for signature in &self.signatures {
            bytes.extend_from_slice(signature.to_string().as_bytes());
        }
        bytes
    }

    /// The key behind each signature, in order -- the actor's first --
    /// each signature checked over the statement's canonical bytes in its
    /// namespace. Whether a key may sign it is the ledger's to say.
    ///
    /// # Errors
    ///
    /// [`Unverified::Signature`] for a signature not over the statement in
    /// its namespace, [`Unverified::Scheme`] for one of a scheme a
    /// statement is not signed in yet, and [`Unverified::Twice`] for a key
    /// that signed twice.
    pub fn signers(&self) -> Result<Vec<PublicKey>, Unverified> {
        let bytes = self.statement.bytes();
        let namespace = self.statement.namespace().word();
        let mut signers: Vec<PublicKey> = Vec::with_capacity(self.signatures.len());
        for (place, schemed) in (1..).zip(&self.signatures) {
            let Schemed::Ed25519(signature) = schemed else {
                return Err(Unverified::Scheme {
                    place,
                    scheme: schemed.scheme(),
                });
            };
            signature
                .verify(namespace, &bytes)
                .map_err(|why| Unverified::Signature { place, why })?;
            let signer = signature.signer();
            if signers.contains(signer) {
                return Err(Unverified::Twice {
                    place,
                    fingerprint: signer.fingerprint(),
                });
            }
            signers.push(signer.clone());
        }
        Ok(signers)
    }
}

/// `bytes` as the text of a statement's lines: no longer than a ledger's
/// entry, printable ASCII and newlines, every line ended.
///
/// # Errors
///
/// [`Error::Long`], and [`Error::Text`] for what is no such text.
pub(crate) fn text(bytes: &[u8]) -> Result<&str, Error> {
    if bytes.len() > LONGEST {
        return Err(Error::Long {
            length: bytes.len(),
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Text)?;
    let printable = text
        .bytes()
        .all(|byte| byte == b'\n' || (b' '..=b'~').contains(&byte));
    if !printable || !text.ends_with('\n') {
        return Err(Error::Text);
    }
    Ok(text)
}

/// The signed statement `bytes` write, in the one way [`Signed::bytes`]
/// writes it: the statement's lines, then one signature or more.
///
/// # Errors
///
/// [`Error::Long`], [`Error::Text`] for what is no text of its lines,
/// [`Error::Line`] for a line that is not the form's, [`Error::Unsigned`]
/// for no signature, [`Error::Signatures`] for signatures that do not
/// read, and [`Error::Written`] for signatures written another way than
/// [`Signed::bytes`] writes them. Whether they hold is
/// [`Signed::signers`]'s.
pub fn read(bytes: &[u8]) -> Result<Signed, Error> {
    let text = text(bytes)?;
    // The statement ends where the first signature begins: no field's key
    // is `signature`.
    let ends = text
        .match_indices('\n')
        .map(|(at, _)| at + 1)
        .find(|&at| text[at..].starts_with("signature "))
        .unwrap_or(text.len());
    let (lines, signatures) = text.split_at(ends);
    let statement =
        Statement::read_lines(lines.lines()).map_err(|(line, why)| Error::Line { line, why })?;
    if signatures.is_empty() {
        return Err(Error::Unsigned);
    }
    let signatures =
        Schemed::read(signatures, lines.lines().count() + 1).map_err(Error::Signatures)?;
    let signed = Signed {
        statement,
        signatures,
    };
    if signed.bytes() != bytes {
        return Err(Error::Written);
    }
    Ok(signed)
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::{PrivateKey, Schemed};

    use super::{Error, LONGEST, Signed, Unverified, read};
    use crate::statement::{Field, Malformed, Namespace, Statement};

    fn statement(kind: &str) -> Statement {
        Statement::new(
            Namespace::new("atomos-test", kind).expect("a namespace"),
            vec![Field::new("day", "2026-12-24").expect("a field")],
        )
    }

    fn key() -> PrivateKey {
        PrivateKey::generate().expect("a key")
    }

    #[test]
    fn signatures_written_another_way_than_their_one_are_refused() {
        // Technique: equivalence classes of the armour written otherwise
        // -- indented, unwrapped, a blank line; oracle: decision 0349 --
        // one way of writing, so that a ledger keeps one entry for one
        // statement and its signatures.
        let signed = Signed::made(statement("act"), &key()).expect("signed");
        let text = String::from_utf8(signed.bytes()).expect("text");
        assert!(read(text.as_bytes()).is_ok());
        let begin = "-----BEGIN SSH SIGNATURE-----\n";
        let end = "-----END SSH SIGNATURE-----\n";
        let (head, rest) = text.split_once(begin).expect("its armour");
        let (body, tail) = rest.split_once(end).expect("its armour's end");
        let indented = body.replace('\n', "\n  ");
        let indented = format!("  {}", indented.trim_end_matches(' '));
        for other in [
            format!("{head}{begin}{indented}{end}{tail}"),
            format!("{head}{begin}{}\n{end}{tail}", body.replace('\n', "")),
            format!("{head}{begin}\n{body}{end}{tail}"),
        ] {
            assert!(
                matches!(read(other.as_bytes()), Err(Error::Written)),
                "{other}"
            );
        }
    }

    #[test]
    fn a_signed_statement_reads_back_byte_for_byte_with_its_signers_in_order() {
        // Technique: round trip; oracle: what is read is what was written,
        // and the actor's key is the first signer, the further signer's the
        // second.
        let (actor, further) = (key(), key());
        let mut signed = Signed::made(statement("act"), &actor).expect("signed");
        signed.sign(&further).expect("signed again");
        let bytes = signed.bytes();
        let read = read(&bytes).expect("it reads");
        assert_eq!(read.bytes(), bytes);
        assert_eq!(read.statement(), signed.statement());
        assert_eq!(read.signatures().len(), 2);
        assert_eq!(
            read.signers().expect("they hold"),
            vec![
                actor.public().expect("a key"),
                further.public().expect("a key")
            ]
        );
    }

    #[test]
    fn a_signature_for_another_kind_is_none_for_this_one() {
        // Technique: state-based (domain separation); oracle: decision
        // 0349 -- every signature is made in its statement's namespace, so
        // a signature moved onto another kind's statement does not hold.
        let actor = key();
        let one = Signed::made(statement("one"), &actor).expect("signed");
        let other = Signed::made(statement("other"), &actor).expect("signed");
        let moved = Signed {
            statement: other.statement().clone(),
            signatures: one.signatures().to_vec(),
        };
        let error = moved.signers().expect_err("refused");
        assert!(
            matches!(error, Unverified::Signature { place: 1, .. }),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_composite_signature_reads_and_is_refused_as_no_signer_yet() {
        // Technique: partition (the schemes a signature line names);
        // oracle: decision 0452 item 7 -- the composite line reads as
        // decision 0353 writes it, and a statement's signers are
        // administrators' Ed25519 keys until roadmap M4.20: a composite
        // signature is refused at its place, naming its scheme.
        let mut signed = Signed::made(statement("act"), &key()).expect("signed");
        let bytes = signed.statement().bytes();
        signed.signatures.push(Schemed::Composite(
            atomos_vault::administrator::seed::Seed::generate()
                .expect("a seed")
                .identity()
                .expect("its keys")
                .signing()
                .sign(atomos_cryptography::signature::Namespace::Ledger, &bytes)
                .expect("signed"),
        ));
        let read = read(&signed.bytes()).expect("its lines read");
        assert_eq!(read.signatures().len(), 2);
        let error = read.signers().expect_err("refused");
        assert!(
            matches!(
                error,
                Unverified::Scheme {
                    place: 2,
                    scheme: "composite"
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            atomos_error::said(&error),
            "signature 2 is a composite signature, and a statement is signed by an \
             administrator's Ed25519 key"
        );
    }

    #[test]
    fn one_key_signing_twice_is_refused_as_one_signer() {
        // Technique: boundary (a duplicate); oracle: decision 0349 -- a key
        // is one signer, so a key signing again is refused, never counted
        // twice.
        let actor = key();
        let mut signed = Signed::made(statement("act"), &actor).expect("signed");
        signed.sign(&actor).expect("signed again");
        let error = signed.signers().expect_err("refused");
        assert!(
            matches!(&error, Unverified::Twice { place: 2, fingerprint }
                if *fingerprint == actor.public().expect("a key").fingerprint()),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn what_is_not_the_form_is_refused_at_its_line() {
        // Technique: equivalence partitioning over every part of the
        // form; oracle: the form decision 0349 writes, each refusal at the
        // line it names.
        // A text, and what its refusal must be.
        type Case = (String, fn(&Error) -> bool);
        let signed = Signed::made(statement("act"), &key()).expect("signed");
        let text = String::from_utf8(signed.bytes()).expect("text");
        let cases: [Case; 9] = [
            (
                text.replacen("atomos-statement\n", "atomos-statement 1\n", 1),
                |error| matches!(error, Error::Line { line: 1, why: None }),
            ),
            (text.replacen("namespace ", "namespaces ", 1), |error| {
                matches!(error, Error::Line { line: 2, why: None })
            }),
            (
                text.replacen("atomos-test/act", "atomos-test", 1),
                |error| {
                    matches!(
                        error,
                        Error::Line {
                            line: 2,
                            why: Some(Malformed::Namespace { .. })
                        }
                    )
                },
            ),
            (text.replacen("day 2026", "Day 2026", 1), |error| {
                matches!(
                    error,
                    Error::Line {
                        line: 3,
                        why: Some(Malformed::Key { .. })
                    }
                )
            }),
            (
                text.replacen("day 2026-12-24", "day  2026-12-24", 1),
                |error| {
                    matches!(
                        error,
                        Error::Line {
                            line: 3,
                            why: Some(Malformed::Value { .. })
                        }
                    )
                },
            ),
            (text.replacen("day", "d\u{e4}y", 1), |error| {
                matches!(error, Error::Text)
            }),
            (text.replacen("day", "d\tay", 1), |error| {
                matches!(error, Error::Text)
            }),
            (text.trim_end().to_owned(), |error| {
                matches!(error, Error::Text)
            }),
            (
                text.replacen("signature ed25519", "signature rsa", 1),
                |error| matches!(error, Error::Signatures(_)),
            ),
        ];
        for (case, expected) in cases {
            let error = read(case.as_bytes()).expect_err(&case);
            assert!(expected(&error), "{case:?}: {}", atomos_error::said(&error));
        }
        assert!(matches!(read(&[0xff, b'\n']), Err(Error::Text)));
    }

    #[test]
    fn a_statement_without_a_signature_vouches_for_nothing() {
        // Technique: boundary (none); oracle: a ledger's entry is signed.
        let bytes = statement("act").bytes();
        let error = read(&bytes).expect_err("refused");
        assert!(
            matches!(error, Error::Unsigned),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_statement_longer_than_an_entry_is_refused_before_it_is_read() {
        // Technique: boundary values at the entry's length; oracle: an
        // entry bundle writes an entry's length in two bytes, so one byte
        // more is refused as long and the longest is read as any other.
        let signed = Signed::made(statement("act"), &key()).expect("signed");
        let mut bytes = signed.bytes();
        bytes.resize(LONGEST, b'x');
        let error = read(&bytes).expect_err("no signature's armour");
        assert!(
            !matches!(error, Error::Long { .. }),
            "{}",
            atomos_error::said(&error)
        );
        bytes.push(b'x');
        let error = read(&bytes).expect_err("refused");
        assert!(
            matches!(error, Error::Long { length } if length == LONGEST + 1),
            "{}",
            atomos_error::said(&error)
        );
    }
}
