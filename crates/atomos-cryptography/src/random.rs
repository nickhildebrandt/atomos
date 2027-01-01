// SPDX-License-Identifier: Apache-2.0

//! Randomness, from one place: OpenSSL's generator, which the kernel seeds
//! through `getrandom(2)` and which therefore waits until the kernel's own
//! is ready ([decision 0040](../../../docs/decisions/0040-openssl-everywhere.md)).
//!
//! Two kinds, as OpenSSL keeps two generators apart (the standard's section
//! 3.7): [`private`] for what is secret -- a passphrase, a preshared
//! secret -- and [`public`] for what is seen -- a salt, a nonce, an
//! identifier -- so that what an attacker sees of the one tells nothing of
//! the other. A symmetric key is drawn from the private one by its kind
//! alone ([`key`]), as the register of keys says ([`crate::policy::keys`]).
//!
//! Numbers that repeat from their seed are no randomness at all, and are
//! drawn from the workspace's one seeded generator,
//! `atomos_syscall_process::random::Seeded`, which can stand in for neither
//! kind.

use crate::policy::keys::{Algorithm, KeyKind};

atomos_error::error! {
    /// The machine produced no randomness.
    #[error("this machine would not produce randomness: {why}")]
    #[derive(Debug)]
    pub struct Unavailable {
        /// What OpenSSL said.
        pub why: crate::Refused,
    }
}

/// `bytes` filled with randomness for what is to stay secret, in their place:
/// a key's box, which a key made on the stack and moved in would leave a
/// copy of behind.
///
/// # Errors
///
/// [`Unavailable`], where the machine produced none.
pub fn private(bytes: &mut [u8]) -> Result<(), Unavailable> {
    atomos_openssl::rand::rand_priv_bytes(bytes).map_err(|why| Unavailable { why: why.into() })
}

atomos_error::error! {
    /// A key not made: its kind's keys are of another algorithm, or the
    /// machine produced no randomness.
    #[derive(Debug)]
    pub enum Unmade {
        /// The register makes the kind's keys of another algorithm than the
        /// generator asked makes.
        #[error("{kind} is not made as {asked}")]
        Kind {
            /// The kind.
            kind: KeyKind,
            /// What the generator makes, as a person reads it.
            asked: &'static str,
        },
        /// The register derives the kind's keys from another's, or a program
        /// that holds them makes them ([`KeyKind::is_made`]).
        #[error(
            "{kind} is not made by atomos's generators: the register says it is {}",
            kind.row().origin
        )]
        Origin {
            /// The kind.
            kind: KeyKind,
        },
        /// The machine produced no randomness.
        #[error(transparent)]
        Unavailable(#[from] Unavailable),
    }
}

/// A symmetric key nobody has seen, of the kind of the register `kind` is
/// ([`crate::policy::keys`]): [`atomos_secret::KEY`] bytes of [`private`]
/// randomness, drawn into the box that holds it. The one way to a new
/// symmetric key, so that no key is made that the register does not name;
/// [`private`] is for a secret that is no key of the register -- a
/// salt's secret, a check value.
///
/// # Errors
///
/// [`Unmade::Origin`] for a kind whose keys are derived or a program's,
/// [`Unmade::Kind`] for a kind whose keys are no symmetric keys of that
/// length, [`Unmade::Unavailable`] where the machine produced no
/// randomness.
pub fn key(kind: KeyKind) -> Result<atomos_secret::Key, Unmade> {
    drawn(
        kind,
        Algorithm::Symmetric(atomos_secret::KEY),
        "a symmetric key",
    )
}

/// [`atomos_secret::KEY`] bytes of [`private`] randomness for a key of
/// `kind`, where its algorithm is `algorithm`, which a generator that
/// makes `asked` takes.
pub(crate) fn drawn(
    kind: KeyKind,
    algorithm: Algorithm,
    asked: &'static str,
) -> Result<atomos_secret::Key, Unmade> {
    if !kind.is_made() {
        return Err(Unmade::Origin { kind });
    }
    if kind.algorithm() != Some(algorithm) {
        return Err(Unmade::Kind { kind, asked });
    }
    let mut drawn = Ok(());
    let key = atomos_secret::SecretBox::init_with_mut(|key: &mut [u8; atomos_secret::KEY]| {
        drawn = private(key);
    });
    drawn?;
    Ok(key)
}

/// `bytes` filled with randomness for what is seen: a salt, a nonce, an
/// identifier.
///
/// # Errors
///
/// [`Unavailable`], where the machine produced none.
pub fn public(bytes: &mut [u8]) -> Result<(), Unavailable> {
    atomos_openssl::rand::rand_bytes(bytes).map_err(|why| Unavailable { why: why.into() })
}

/// `N` bytes of [`public`] randomness.
///
/// # Errors
///
/// [`Unavailable`], where the machine produced none.
pub fn public_array<const N: usize>() -> Result<[u8; N], Unavailable> {
    let mut bytes = [0u8; N];
    public(&mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::{Unavailable, private, public, public_array};

    #[test]
    fn each_kind_fills_its_bytes_to_the_last_and_never_twice_the_same() {
        // A fill that stopped short would leave zeros a key is then made of.
        for fill in [private, public] {
            let (mut one, mut two) = ([0u8; 32], [0u8; 32]);
            fill(&mut one).expect("filled");
            fill(&mut two).expect("filled");
            assert_ne!(one, two);
            assert!(one[24..].iter().any(|byte| *byte != 0), "{one:?}");
        }
        assert_ne!(
            public_array::<16>().expect("filled"),
            public_array::<16>().expect("filled")
        );
    }

    #[test]
    fn a_machine_without_randomness_is_said_with_what_openssl_said() {
        let said = Unavailable {
            why: atomos_openssl::error::ErrorStack::get().into(),
        }
        .to_string();
        assert!(
            said.starts_with("this machine would not produce randomness: "),
            "{said}"
        );
    }
}
