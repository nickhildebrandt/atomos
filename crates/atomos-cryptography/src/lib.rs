// SPDX-License-Identifier: Apache-2.0

//! The one place atomos's own code chooses cryptography
//! ([decision 0074](../../../docs/decisions/0074-the-cryptography-crate.md)).
//!
//! The standard the owner accepted on 2026-12-13 says, purpose by purpose,
//! which algorithm atomos uses, with which parameters, and why; [`policy`]
//! holds it as data -- the parameters the modules here read, typed, beside
//! the standard's words -- with the standing exceptions a constraint outside
//! atomos dictates. Every other module here is what a crate asks for in its
//! stead: a [`digest`], [`random`] bytes, a [`seal`], an [`object`] sealed
//! in segments under a key of its own, a seal under a key used once
//! ([`one_seal`]: a synchronised collection's entries), a key from a
//! [`password`] or from another key ([`mod@derive`]), a [`mac`], CHAP's
//! response a PPPoE line's concentrator dictates ([`chap`]), Mozilla's
//! content signatures as Firefox verifies them ([`content_signature`]), the Secret
//! Service API's encrypted transfer of a secret ([`secret_service`]), the
//! composite [`signature`] every signature of atomos's is, a
//! [`certificate`] atomos issues or someone else did, and a signature
//! someone else made verified by its key, CMS's `SignedData` a signature
//! travels in where a format asks for CMS or PKCS #7 ([`cms`]:
//! Authenticode, a kernel module's signature), HPKE with MLKEM1024-P384,
//! the suite every key atomos wraps to a holder is wrapped by, its one
//! `wrap` and `unwrap` and the key commitment of a container that wraps
//! one key to several (roadmap M4.18; [`hpke`]), every key of an identity made from one seed --
//! its composite signing key, its HPKE recipient key and its SSH login key
//! ([`identity`]), the key that signs SSH's certificates ([`ssh`]), the
//! cipher a time packet of NTS is sealed with ([`nts`]), a key's public
//! half and its signatures in the forms the standards write them
//! ([`public_key`]), the one JSON Web Signature and JSON Web Key of atomos,
//! a token's signature verified by the closed list of the policy's
//! [`Purpose::SignedTokens`](policy::Purpose::SignedTokens) ([`jose`]), the
//! one-time passwords a person's authenticator shows ([`one_time`]), QUIC's
//! packet protection and TLS handshake for the link between two atomos
//! devices ([`quic`]), the TPM -- built with the feature `tpm` alone
//! (`tpm`) --, the TPM as data without one -- atomos's NV indices, its
//! policy digests and `.pcrsig` ([`tpm_policy`]) -- and the credential a
//! verifier challenges a TPM with, made without one ([`tpm_credential`]), a
//! [`tls`] client -- or the TLS server a test stands up for one to ask --
//! and the socket TLS is made over, which no signal interrupts
//! ([`tls::Uninterrupted`], what every socket of atomos's given a timeout is
//! read through) -- and the servers of the world's atomos itself fetches
//! from below the standard's strict level, each approved with its reason
//! ([`approved`]). A change of the standard is a change of this crate.
//!
//! The implementations are OpenSSL's, Debian's (Q-204, decision 0040). This
//! crate is the one that links it but for the crates and files
//! `ci/cryptography-dependents.tsv` lists, each with the item of the
//! standard's phase-2 plan or the standing exception that ends it, which
//! the `contract` stage holds on what Cargo resolved. None of OpenSSL's
//! types leaves this crate: a refusal is a [`Refused`], which says
//! what OpenSSL said and is nothing that can be called. [`base64`] is here
//! for the same reason: OpenSSL writes it (Q-205). And SSH's wire encoding
//! ([`ssh::wire`]), the form every SSH key, signature and certificate of
//! atomos's is written and read in: the key formats have one owner, and it
//! is this crate.
//!
//! Secrets in memory that this crate makes or is handed live in
//! `atomos_secret`'s types, which wipe them and print nothing of them
//! (decision 0156), and are compared in constant time: two such secrets by
//! [`secret::equal_held`], bytes by [`secret::equal`].

#![forbid(unsafe_code)]

pub mod age;
pub mod approved;
pub mod base64;
pub mod certificate;
pub mod chap;
pub mod cms;
pub mod content_signature;
mod der;
pub mod derive;
pub mod digest;
pub mod hpke;
pub mod identity;
pub mod jose;
pub mod kem;
pub mod key;
pub mod mac;
pub mod nts;
pub mod object;
pub mod one_seal;
pub mod one_time;
pub mod password;
pub mod policy;
pub mod public_key;
pub mod quic;
pub mod random;
pub mod seal;
pub mod secret;
pub mod secret_service;
pub mod signature;
pub mod ssh;
pub mod tls;
#[cfg(feature = "tpm")]
pub mod tpm;
pub mod tpm_credential;
pub mod tpm_policy;

/// What OpenSSL said when it refused, as its words -- or what this crate
/// refused before asking it, as the policy's: the one form an error of the
/// library's leaves this crate in, so that no crate holds an OpenSSL object
/// it could call.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Refused(Said);

/// Who refused, and in whose words.
#[derive(Debug)]
enum Said {
    /// OpenSSL, its error queue as it said it.
    Library(atomos_openssl::error::ErrorStack),
    /// This crate, by the policy, before any call: a key of a kind it does
    /// not name, a key of another kind than an operation takes.
    Policy(&'static str),
    /// This crate, refusing a name it was handed or read -- an alternative
    /// name of a certificate or a request, a server's name -- boxed, so
    /// that a refusal stays as small as OpenSSL's stack makes it.
    Name(Box<Named>),
}

/// A name refused: in `words`, with the name and why.
#[derive(Debug)]
struct Named {
    /// What the name is not.
    words: &'static str,
    /// The name, as it was handed or read.
    name: String,
    /// The rule it breaks.
    why: String,
}

impl std::fmt::Display for Said {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Library(stack) => stack.fmt(formatter),
            Self::Policy(words) => formatter.write_str(words),
            Self::Name(named) => {
                let Named { words, name, why } = &**named;
                write!(formatter, "{words} {name:?}: {why}")
            }
        }
    }
}

impl Refused {
    /// A refusal of this crate's own, in `words`: what the policy does not
    /// allow, said before OpenSSL is asked.
    pub(crate) fn policy(words: &'static str) -> Self {
        Self(Said::Policy(words))
    }

    /// A refusal of `name`, in `words` -- what the name is not -- and
    /// `why`, the rule it breaks: the name said as a Rust string literal
    /// says it, so that a control character a peer wrote is shown escaped.
    pub(crate) fn name(words: &'static str, name: &str, why: impl std::fmt::Display) -> Self {
        Self(Said::Name(Box::new(Named {
            words,
            name: name.to_owned(),
            why: why.to_string(),
        })))
    }
}

impl From<atomos_openssl::error::ErrorStack> for Refused {
    fn from(stack: atomos_openssl::error::ErrorStack) -> Self {
        Self(Said::Library(stack))
    }
}

#[cfg(test)]
mod tests {
    use super::Refused;

    #[test]
    fn a_library_error_says_what_openssl_said_and_nothing_else() {
        let stack =
            atomos_openssl::bn::BigNum::from_hex_str("not hexadecimal").expect_err("refused");
        let words = stack.to_string();
        assert_ne!(words, "");
        let error = Refused::from(stack);
        assert_eq!(error.to_string(), words);
        assert!(std::error::Error::source(&error).is_none());
    }

    #[test]
    fn a_refusal_of_a_name_says_its_words_the_name_escaped_and_why() {
        let error = Refused::name("a name that is no host's name", "a\nb", "a character");
        assert_eq!(
            error.to_string(),
            "a name that is no host's name \"a\\nb\": a character"
        );
        assert!(std::error::Error::source(&error).is_none());
    }

    #[test]
    fn a_refusal_of_the_policy_says_its_own_words_and_nothing_else() {
        let error = Refused::policy("a key of a kind the policy does not name");
        assert_eq!(
            error.to_string(),
            "a key of a kind the policy does not name"
        );
        assert!(std::error::Error::source(&error).is_none());
    }
}
