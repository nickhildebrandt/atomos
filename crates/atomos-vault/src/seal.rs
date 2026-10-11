// SPDX-License-Identifier: Apache-2.0

//! The cryptography, and nothing else.
//!
//! Three operations — derive a key from a passphrase, seal something, open it
//! again — and each is a few lines around a library. What is here rather than
//! in the library is the *policy*: which algorithm, how long a nonce, and what
//! travels as associated data.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use secrecy::{ExposeSecret as _, SecretBox};

use crate::format;
use crate::format::Error;

/// How long a key is, in bytes.
pub(crate) const KEY: usize = 32;

/// How long a nonce is, in bytes.
///
/// XChaCha20-Poly1305's, and the reason the variant was chosen: at 192 bits a
/// random nonce needs no counter and no state, which is what a file rewritten
/// by several tools over years should not have to keep.
const NONCE: usize = 24;

/// Bytes nobody can predict, from the kernel.
///
/// `getrandom(2)` through a crate this workspace already has, rather than the
/// obvious crate for it — see
/// [decision 0012](../../../docs/decisions/0012-the-vault-format.md).
pub(crate) fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0u8; N];
    fill(&mut bytes)?;
    Ok(bytes)
}

/// [`random`] into a place that is already there -- a key's box, which a
/// key made on the stack and moved in would leave a copy of behind.
pub(crate) fn fill(bytes: &mut [u8]) -> Result<(), Error> {
    let mut filled = 0;
    while filled < bytes.len() {
        // Short reads are the documented behaviour, not an error: the call
        // returns what it could and is asked again for the rest.
        let got =
            rustix::rand::getrandom(&mut bytes[filled..], rustix::rand::GetRandomFlags::empty())
                .map_err(|error| Error::Unusable {
                    what: format!("this machine would not produce randomness: {error}"),
                })?;
        if got == 0 {
            return Err(Error::Unusable {
                what: "this machine produced no randomness at all".to_owned(),
            });
        }
        filled += got;
    }
    Ok(())
}

/// The key a passphrase opens a vault with.
///
/// The parameters come out of the header, which is also what the result is
/// bound to: a header edited to ask for a cheaper derivation produces a
/// different key and therefore does not unwrap anything — one refusal, before
/// the floor's.
pub(crate) fn derive(
    passphrase: &SecretBox<str>,
    header: &str,
) -> Result<SecretBox<[u8; KEY]>, Error> {
    let (cost, salt) = format::parameters(header)?;
    if !cost.is_sound() {
        return Err(Error::Weak { asked: cost });
    }
    if !cost.is_bounded() {
        return Err(Error::Excessive { asked: cost });
    }

    let parameters =
        Params::new(cost.m_cost, cost.t_cost, cost.p_cost, Some(KEY)).map_err(|error| {
            Error::Unusable {
                what: format!("the key derivation refused those parameters: {error}"),
            }
        })?;

    // Derived straight into the box: a key made on the stack and moved in
    // leaves a copy behind wherever the move went through.
    let mut derived = Ok(());
    let key =
        SecretBox::init_with_mut(|key: &mut [u8; KEY]| {
            derived = Argon2::new(Algorithm::Argon2id, Version::V0x13, parameters)
                .hash_password_into(passphrase.expose_secret().as_bytes(), &salt, key);
        });
    derived.map_err(|error| Error::Unusable {
        what: format!("the key could not be derived: {error}"),
    })?;
    Ok(key)
}

/// Seal something, with a fresh nonce in front of it, bound to `about`.
///
/// The one thing this file decides that is not an algorithm: every sealing is
/// bound to something that says *where it belongs* -- an entry to its own name,
/// the master key to the header it sits under. So a line moved between vaults,
/// or a name changed in an editor, fails to open rather than opening as
/// something else.
pub(crate) fn seal(
    key: &SecretBox<[u8; KEY]>,
    plain: &[u8],
    about: &[u8],
) -> Result<Vec<u8>, Error> {
    let nonce = random::<NONCE>()?;
    let cipher = XChaCha20Poly1305::new(key.expose_secret().into());

    let mut sealed = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plain,
                aad: about,
            },
        )
        .map_err(|_| Error::Unusable {
            what: "the secret could not be sealed".to_owned(),
        })?;

    let mut out = nonce.to_vec();
    out.append(&mut sealed);
    Ok(out)
}

/// Open something sealed. The error says nothing about why.
///
/// Deliberately: a caller turns this into the message that fits — a wrong
/// passphrase for the master key, an edited file for an entry — and the
/// difference between "the key is wrong" and "the bytes are wrong" is not
/// something to tell whoever is holding the file.
pub(crate) fn unseal(
    key: &SecretBox<[u8; KEY]>,
    sealed: &[u8],
    about: &[u8],
) -> Result<SecretBox<Vec<u8>>, ()> {
    let (nonce, rest) = sealed.split_at_checked(NONCE).ok_or(())?;
    let cipher = XChaCha20Poly1305::new(key.expose_secret().into());

    let nonce: [u8; NONCE] = nonce.try_into().map_err(|_| ())?;
    let plain = cipher
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: rest,
                aad: about,
            },
        )
        .map_err(|_| ())?;
    Ok(SecretBox::new(Box::new(plain)))
}

#[cfg(test)]
mod tests {
    use super::{KEY, fill, seal, unseal};
    use secrecy::SecretBox;

    fn key(byte: u8) -> SecretBox<[u8; KEY]> {
        SecretBox::new(Box::new([byte; KEY]))
    }

    #[test]
    fn what_was_sealed_comes_back() {
        use secrecy::ExposeSecret as _;
        let sealed = seal(&key(1), b"a secret", b"its name").expect("sealed");
        let plain = unseal(&key(1), &sealed, b"its name").expect("opened");
        assert_eq!(plain.expose_secret().as_slice(), b"a secret");
    }

    #[test]
    fn a_key_made_in_its_place_is_random_to_its_last_byte() {
        // A vault's master key is made in its box by this: a fill that
        // stopped short would leave zeros every entry is then sealed with.
        let (mut one, mut two) = ([0u8; KEY], [0u8; KEY]);
        fill(&mut one).expect("filled");
        fill(&mut two).expect("filled");
        assert_ne!(one, two);
        assert!(one[KEY - 8..].iter().any(|byte| *byte != 0), "{one:?}");
    }

    #[test]
    fn the_same_secret_twice_is_different_bytes() {
        // A fresh nonce each time, so two vaults holding the same secret do
        // not say so to anybody who can see both.
        let once = seal(&key(1), b"a secret", b"n").expect("sealed");
        let twice = seal(&key(1), b"a secret", b"n").expect("sealed");
        assert_ne!(once, twice);
    }

    #[test]
    fn another_key_does_not_open_it() {
        let sealed = seal(&key(1), b"a secret", b"n").expect("sealed");
        assert!(unseal(&key(2), &sealed, b"n").is_err());
    }

    #[test]
    fn a_name_it_was_not_sealed_against_does_not_open_it() {
        // Which is what stops an entry being renamed, or moved into another
        // vault, by editing a text file.
        let sealed = seal(&key(1), b"a secret", b"its name").expect("sealed");
        assert!(unseal(&key(1), &sealed, b"another name").is_err());
    }

    #[test]
    fn a_byte_changed_anywhere_stops_it_opening() {
        let sealed = seal(&key(1), b"a secret", b"n").expect("sealed");
        for index in 0..sealed.len() {
            let mut edited = sealed.clone();
            edited[index] ^= 1;
            assert!(
                unseal(&key(1), &edited, b"n").is_err(),
                "byte {index} could be changed"
            );
        }
    }

    #[test]
    fn something_too_short_to_hold_a_nonce_is_not_a_secret() {
        // A truncated file is a file, and reading past the end of one is how a
        // parser becomes a vulnerability.
        for length in 0..24 {
            assert!(unseal(&key(1), &vec![0u8; length], b"n").is_err());
        }
    }
}
