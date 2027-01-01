// SPDX-License-Identifier: Apache-2.0

//! A statement and its signatures: as a ledger keeps it, held apart,
//! read, and checked.
//!
//! Its signatures are held apart from its lines by their mark alone
//! ([`separated`]), before any line of it is read, and both bounds of the
//! form -- [`LONGEST`] bytes, [`SIGNATURES`] signatures -- are held there,
//! before any signature is checked. So a reader that must check before it
//! reads (an update's manifest, REQ-SIGN-215) and one that reads, then asks
//! who may sign ([`read`]: a ledger's entry, a register's act) take the
//! same bytes by the same bounds.

use atomos_vault::administrator::{
    self, MARK, PrivateKey, PublicKey, Schemed, Separated, Signature,
};

use crate::statement::{Malformed, Statement};

/// The most a signed statement is, in bytes, its lines and its signatures:
/// what one entry of a ledger holds -- an entry bundle of C2SP's
/// tlog-tiles writes its length in two bytes
/// (`atomos_ledger::bundle::LONGEST`) -- and the one bound of every signed
/// text of the form, a register's act and an update's manifest among them.
pub const LONGEST: usize = 65_535;

/// The most signatures a statement carries: its actor's, a further
/// signer's where a kind asks one, and room beside them for a scheme added
/// (roadmap M4.41).
pub const SIGNATURES: usize = 8;

atomos_error::error! {
    /// Why bytes are no statement, or no signed one.
    #[derive(Debug)]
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
        /// More signatures than a statement carries.
        #[error(
            "the statement carries {count} signatures, and a statement carries at most {SIGNATURES}"
        )]
        Many {
            /// How many it carries.
            count: usize,
        },
        /// The signatures after the lines do not read.
        #[error("the statement's signatures do not read")]
        Signatures(#[source] administrator::Malformed),
        /// Signatures that read, written another way than their one: indented,
        /// wrapped otherwise or with a blank line. A ledger keeps one entry for
        /// one statement and its signatures.
        #[error("the statement's signatures are not written in their one way")]
        Written,
    }
}

atomos_error::error! {
    /// Why a signed statement's signatures do not hold.
    #[derive(Debug)]
    pub enum Unverified {
        /// A signature that is not over the statement, in its namespace.
        #[error("signature {place}, by {fingerprint}, is not over the statement in its namespace")]
        Signature {
            /// Its place in the list, from one.
            place: usize,
            /// The fingerprint of the key it names.
            fingerprint: String,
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
}

atomos_error::error! {
    /// Why a statement of a kind was not signed: one failure of the one form
    /// for every kind -- a value no field of the form holds, or a key that
    /// could not sign -- whose subject, an act or a manifest, the caller says.
    #[derive(Debug)]
    pub enum Unsigned {
        /// A value no field of the form holds.
        #[error("it is no statement of the one form")]
        Form(#[source] Malformed),
        /// What the key could not do.
        #[error("the key did not sign it")]
        Key(#[source] administrator::Error),
    }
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

    /// The statement a kind wrote -- or why its values are none the form
    /// holds -- signed by `key`: how every kind of the form is signed.
    ///
    /// # Errors
    ///
    /// [`Unsigned::Form`] for the value the form refused, and
    /// [`Unsigned::Key`] for what the key could not do.
    pub fn of(statement: Result<Statement, Malformed>, key: &PrivateKey) -> Result<Self, Unsigned> {
        Self::made(statement.map_err(Unsigned::Form)?, key).map_err(Unsigned::Key)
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
        self.text().into_bytes()
    }

    /// It written out as the text it is, printable ASCII a line each.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = self.statement.text();
        text.push_str(&written(&self.signatures));
        text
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
            let signer = signature.signer();
            signature
                .verify(namespace, &bytes)
                .map_err(|why| Unverified::Signature {
                    place,
                    fingerprint: signer.fingerprint(),
                    why,
                })?;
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

/// `signatures` written out, each its line and its armour: their one way.
fn written(signatures: &[Schemed]) -> String {
    signatures.iter().map(ToString::to_string).collect()
}

/// The lines of the signed statement `bytes` write, held apart from its
/// signatures by their mark alone -- the first line that begins
/// `signature `, which no line of a statement begins with -- no line of
/// them read: what a verifier checks the signatures over, before anything
/// parses the lines (REQ-SIGN-215), and what [`read`] reads them from.
///
/// # Errors
///
/// [`Error::Long`] for more than [`LONGEST`] bytes, [`Error::Unsigned`]
/// for no signature and [`Error::Many`] for more than [`SIGNATURES`] --
/// both counted by their mark, before any signature is read --
/// [`Error::Signatures`] for signatures that do not read, and
/// [`Error::Written`] for signatures written another way than
/// [`Signed::bytes`] writes them -- each before any signature is checked.
pub fn separated(bytes: &[u8]) -> Result<Separated<'_>, Error> {
    if bytes.len() > LONGEST {
        return Err(Error::Long {
            length: bytes.len(),
        });
    }
    // Each signature begins a line with its mark, which no line of a
    // statement and no armour holds: counted over the raw bytes, so that
    // none and too many are refused before any signature is read.
    let mark = MARK.as_bytes();
    let count = usize::from(bytes.starts_with(mark))
        + bytes
            .windows(mark.len() + 1)
            .filter(|window| window.first() == Some(&b'\n') && window.ends_with(mark))
            .count();
    match count {
        0 => return Err(Error::Unsigned),
        count if count > SIGNATURES => return Err(Error::Many { count }),
        _ => {}
    }
    let separated = Schemed::separated(bytes, LONGEST).map_err(Error::Signatures)?;
    // The armour's reader takes its lines wrapped anyhow, as OpenSSH
    // writes and reads them; a statement's signatures have one writing.
    if bytes.strip_prefix(separated.statement) != Some(written(&separated.signatures).as_bytes()) {
        return Err(Error::Written);
    }
    Ok(separated)
}

/// The signed statement `bytes` write, in the one way [`Signed::bytes`]
/// writes it: the statement's lines, then one signature or more, held
/// apart first ([`separated`]) and the lines read after.
///
/// # Errors
///
/// What [`separated`] refuses, then [`Error::Text`] for lines that are no
/// text of the form and [`Error::Line`] for a line that is not the form's.
/// Whether the signatures hold is [`Signed::signers`]'s.
pub fn read(bytes: &[u8]) -> Result<Signed, Error> {
    let separated = separated(bytes)?;
    Ok(Signed {
        statement: Statement::read(separated.statement)?,
        signatures: separated.signatures,
    })
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::{PrivateKey, Schemed};

    use super::{Error, LONGEST, SIGNATURES, Signed, Unsigned, Unverified, read, separated};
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
            matches!(&error, Unverified::Signature { place: 1, fingerprint, .. }
                if *fingerprint == actor.public().expect("a key").fingerprint()),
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
        let cases: [Case; 10] = [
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
            (
                text.replacen(
                    "signature ed25519\n",
                    "day 2026-12-24signature ed25519\n",
                    1,
                ),
                |error| matches!(error, Error::Unsigned),
            ),
            // The signatures are held apart first: an unended last line is
            // an armour that does not end.
            (text.trim_end().to_owned(), |error| {
                matches!(error, Error::Signatures(_))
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
        assert!(matches!(read(&[0xff, b'\n']), Err(Error::Unsigned)));
    }

    /// Technique: partition -- a statement the kind wrote, and a value it
    /// could not write. Oracle: decision 0349 as amended 2026-12-31 (one
    /// form, one way of signing every kind). It verifies no bound: the one
    /// refusal of the signer, its subject the caller's to say.
    #[test]
    fn every_kind_is_signed_by_one_way_that_says_why_it_was_not() {
        let key = key();
        let signed = Signed::of(Ok(statement("lock")), &key).expect("signed");
        assert_eq!(
            read(&signed.bytes()).expect("read").statement(),
            &statement("lock")
        );
        let refused = Malformed::Value {
            key: "day".to_owned(),
        };
        let unsigned = Signed::of(Err(refused.clone()), &key).expect_err("refused");
        assert!(
            matches!(&unsigned, Unsigned::Form(malformed) if *malformed == refused),
            "{unsigned:?}"
        );
        assert_eq!(unsigned.to_string(), "it is no statement of the one form");
    }

    /// Verifies: REQ-SIGN-215. Technique: boundary, partition. Oracle: specification.
    /// The form's bounds are held, and the lines held apart unread, before
    /// any signature is read or checked.
    #[test]
    fn the_lines_are_held_apart_unread_and_the_bounds_held_before_a_signature_is_checked() {
        // Technique: boundary values at the count of signatures, and lines
        // no reader takes; oracle: decision 0349 as amended by onestatement
        // -- one bound of signatures and one of length, held before any
        // signature is checked, and the lines held apart by the mark alone
        // (REQ-SIGN-215), so that what is not text still reaches a
        // verifier as raw bytes and no line of it is read.
        let key = key();
        let mut signed = Signed::made(statement("act"), &key).expect("signed");
        for _ in 1..SIGNATURES {
            signed.sign(&self::key()).expect("signed again");
        }
        let bytes = signed.bytes();
        assert_eq!(
            read(&bytes).expect("the most").signatures().len(),
            SIGNATURES
        );
        signed.sign(&self::key()).expect("one more");
        let error = read(&signed.bytes()).expect_err("one too many");
        assert!(
            matches!(error, Error::Many { count } if count == SIGNATURES + 1),
            "{}",
            atomos_error::said(&error)
        );
        // Counted by their marks before any is read: marks over armours
        // that would not read are refused as too many, none of them read.
        let unread = [
            statement("act").bytes(),
            "signature none\n".repeat(SIGNATURES + 1).into_bytes(),
        ]
        .concat();
        assert!(matches!(
            read(&unread),
            Err(Error::Many { count }) if count == SIGNATURES + 1
        ));
        // No text, signed: held apart as raw bytes, the reader of the lines
        // refusing it only after.
        let lines = b"\xff\xfe not a line\n";
        let signature =
            atomos_vault::administrator::Signature::made(&key, "atomos-test/act", lines)
                .expect("a signature");
        let mut raw = lines.to_vec();
        raw.extend_from_slice(
            atomos_vault::administrator::Schemed::Ed25519(signature)
                .to_string()
                .as_bytes(),
        );
        let apart = separated(&raw).expect("held apart");
        assert_eq!(apart.statement, lines);
        assert_eq!(apart.signatures.len(), 1);
        assert!(matches!(read(&raw), Err(Error::Text)));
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
