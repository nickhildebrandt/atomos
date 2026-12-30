// SPDX-License-Identifier: Apache-2.0

//! Randomness, from one place: OpenSSL's generator, which the kernel seeds
//! through `getrandom(2)` and which therefore waits until the kernel's own
//! is ready ([decision 0040](../../../docs/decisions/0040-openssl-everywhere.md)).
//!
//! Two kinds, as OpenSSL keeps two generators apart (the standard's section
//! 3.7): [`private`] for what is secret -- a key, a passphrase, a preshared
//! secret -- and [`public`] for what is seen -- a salt, a nonce, an
//! identifier -- so that what an attacker sees of the one tells nothing of
//! the other.
//!
//! Numbers that repeat from their seed are no randomness at all, and are
//! drawn from the workspace's one seeded generator,
//! `atomos_syscall_process::random::Seeded`, which can stand in for neither
//! kind.

/// The machine produced no randomness.
#[derive(Debug, thiserror::Error)]
#[error("this machine would not produce randomness: {why}")]
pub struct Unavailable {
    /// What OpenSSL said.
    pub why: crate::Refused,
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
