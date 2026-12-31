// SPDX-License-Identifier: Apache-2.0

//! The one statement form of every atomos ledger (integration review
//! IR-15, [decision 0349](../../../docs/decisions/0349-the-project-ledger.md)):
//! who signed what, said once, so that every ledger written on it -- the
//! project ledger first -- is read by one reader and checked by one
//! verifier. The admission register's acts keep the form decision 0379
//! gave them; whether they move onto this one is open (decision 0349 as
//! amended on 2026-12-27).
//!
//! A statement is text, a line each, in one way of writing only:
//!
//! ```text
//! atomos-statement
//! namespace atomos-project/incident.open
//! day 2026-12-24
//! after 7 6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b
//! subject a disk that failed
//! signature ed25519
//! -----BEGIN SSH SIGNATURE-----
//! ...
//! -----END SSH SIGNATURE-----
//! ```
//!
//! - **Its canonical bytes** ([`Statement::bytes`]) are its first line, its
//!   [`Namespace`] -- the ledger and the kind of act, which is also the
//!   namespace every signature over it is made in, so that a signature for
//!   one kind is none for another -- and its [`Field`]s, each `key value`,
//!   in the order its kind writes them. Printable ASCII alone, so that no
//!   two spellings of one character name two statements. A ledger whose
//!   entries another key signs -- the drive's, its devices' -- reads them
//!   alone ([`Statement::read`]).
//! - **Its signatures** follow, the list the update manifest already
//!   carries (`atomos_vault::administrator::Schemed`): each a line naming
//!   its scheme and its armour, Ed25519 as OpenSSH signs today, the
//!   composite of Q-410 a scheme more by its tag (roadmap M4.41). The first
//!   is the actor's, and each after it a further signer's, where a ledger's
//!   kind asks one ([`Signed`]); the project ledger asks none
//!   (D-20261227-1912).
//! - **Its name** is a [`Digest`], `sha512:` and the SHA-512 of its
//!   canonical bytes framed under the domain `atomos-statement` -- the
//!   standard's digest for the names of signed records -- over the
//!   statement alone, so that a signature added later names the same
//!   act.
//!
//! What a ledger chains, and how, is its engine's (`atomos-ledger`, decision
//! 0307): a statement is an entry there, and the tree over the entries is
//! the hash chain IR-15 asked for. Which fields a kind has, and who may
//! sign it, is the ledger's that defines the kind (`atomos-project-ledger`).
//!
//! A statement signed by its actor, written out, and read and checked as a
//! replica receives it; a signature more leaves its name as it was:
//!
//! ```
//! use atomos_statement::{Field, Namespace, Signed, Statement, read};
//! use atomos_vault::administrator::PrivateKey;
//!
//! let statement = Statement::new(
//!     Namespace::new("atomos-project", "incident.open")?,
//!     vec![Field::new("day", "2026-12-24")?],
//! );
//! let actor = PrivateKey::generate()?;
//! let signed = Signed::made(statement, &actor)?;
//!
//! let mut received = read(&signed.bytes())?;
//! assert_eq!(received.statement(), signed.statement());
//! assert_eq!(received.signers()?, [actor.public()?]);
//!
//! received.sign(&PrivateKey::generate()?)?;
//! assert_eq!(received.signers()?.len(), 2);
//! assert_eq!(received.statement().digest(), signed.statement().digest());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod digest;
mod signed;
mod statement;

pub use digest::{Digest, Unnamed};
pub use signed::{Error, LONGEST, Signed, Unverified, read};
pub use statement::{FIRST_LINE, Field, Malformed, Namespace, Statement};
