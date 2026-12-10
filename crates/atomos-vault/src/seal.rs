// SPDX-License-Identifier: Apache-2.0

//! The cryptography, and nothing else.
//!
//! Three operations — derive a key from a passphrase, seal something, open it
//! again — and each is a few lines around a library. What is here rather than
//! in the library is the *policy*: which algorithm, how long a nonce, and what
//! travels as associated data.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use openssl::cipher::Cipher;
use openssl::cipher_ctx::CipherCtx;
use secrecy::{ExposeSecret as _, SecretBox};

use crate::format;
use crate::format::Error;

/// How long a key is, in bytes.
pub(crate) const KEY: usize = 32;

/// How long a nonce is, in bytes: AES-256-GCM-SIV's 96 bits (RFC 8452).
///
/// Random, with no counter and no state, which a file rewritten by several
/// tools over years should not have to keep: the mode is misuse-resistant, so
/// a nonce that came up twice tells only that one secret was sealed twice
/// under it, never the key -- the property the 192 bits of the cipher before
/// it were chosen for, by another road (Q-236).
const NONCE: usize = 12;

/// How long the tag is, in bytes, after the sealed bytes.
const TAG: usize = 16;

/// The nonce of the cipher a vault was sealed with before Q-236,
/// XChaCha20-Poly1305: 192 bits.
pub(crate) const NONCE_BEFORE: usize = 24;

/// AES-256-GCM-SIV, OpenSSL's since 3.2.
fn cipher() -> Result<Cipher, Error> {
    Cipher::fetch(None, "AES-256-GCM-SIV", None).map_err(|error| Error::Unusable {
        what: format!("this OpenSSL has no AES-256-GCM-SIV, which 3.2 and later have: {error}"),
    })
}

/// Bytes nobody can predict: OpenSSL's generator, which the kernel seeds
/// ([decision 0040](../../../docs/decisions/0040-openssl-everywhere.md)).
pub(crate) fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0u8; N];
    fill(&mut bytes)?;
    Ok(bytes)
}

/// [`random`] into a place that is already there -- a key's box, which a
/// key made on the stack and moved in would leave a copy of behind.
pub(crate) fn fill(bytes: &mut [u8]) -> Result<(), Error> {
    openssl::rand::rand_bytes(bytes).map_err(|error| Error::Unusable {
        what: format!("this machine would not produce randomness: {error}"),
    })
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

    // Derived straight into the box: a key made on the stack and moved in
    // leaves a copy behind wherever the move went through. Argon2id version
    // 0x13, OpenSSL's only one; OpenSSL wipes its memory and its copy of the
    // passphrase when it is done. The lanes are computed one after another:
    // threads would need OpenSSL's thread pool set up, a call its Rust
    // binding offers only as `unsafe` code (§3).
    let mut derived = Ok(());
    let key = SecretBox::init_with_mut(|key: &mut [u8; KEY]| {
        derived = openssl::kdf::argon2id(
            None,
            passphrase.expose_secret().as_bytes(),
            &salt,
            None,
            None,
            cost.t_cost,
            cost.p_cost,
            cost.m_cost,
            key,
        );
    });
    derived.map_err(|error| Error::Unusable {
        what: format!("the key could not be derived: {error}"),
    })?;
    Ok(key)
}

/// Seal something, with a fresh nonce in front of it and the tag after it,
/// bound to `about`.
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
    let cipher = cipher()?;
    let sealed = (|| {
        let mut context = CipherCtx::new()?;
        context.encrypt_init(Some(&cipher), Some(key.expose_secret()), Some(&nonce))?;
        // What it is bound to first, which no output comes of.
        context.cipher_update(about, None)?;
        let mut out = nonce.to_vec();
        out.reserve(plain.len() + TAG);
        context.cipher_update_vec(plain, &mut out)?;
        context.cipher_final_vec(&mut out)?;
        let mut tag = [0u8; TAG];
        context.tag(&mut tag)?;
        out.extend_from_slice(&tag);
        Ok::<_, openssl::error::ErrorStack>(out)
    })();
    sealed.map_err(|_| Error::Unusable {
        what: "the secret could not be sealed".to_owned(),
    })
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
    let (body, tag) = rest
        .split_at_checked(rest.len().checked_sub(TAG).ok_or(())?)
        .ok_or(())?;
    let cipher = cipher().map_err(|_| ())?;
    // Opened into the box it is kept in, room made first: a vector that grew
    // would leave the bytes it held before where nothing wipes them.
    let mut plain = SecretBox::new(Box::new(Vec::with_capacity(body.len() + TAG)));
    let opened = (|| {
        let mut context = CipherCtx::new()?;
        context.decrypt_init(Some(&cipher), Some(key.expose_secret()), Some(nonce))?;
        // The tag before the bytes: the mode's synthetic nonce is checked
        // against it as they are opened.
        context.set_tag(tag)?;
        context.cipher_update(about, None)?;
        let out = secrecy::ExposeSecretMut::expose_secret_mut(&mut plain);
        context.cipher_update_vec(body, out)?;
        context.cipher_final_vec(out)?;
        Ok::<_, openssl::error::ErrorStack>(())
    })();
    opened.map_err(|_| ())?;
    Ok(plain)
}

/// Open something sealed with the cipher a vault had before Q-236,
/// XChaCha20-Poly1305, its 192-bit nonce in front: read by
/// [`crate::Vault::converted`] alone, which seals it again, and by an open
/// that says a vault is in that form. The one place the `RustCrypto` crate
/// stays, until 1.0 (Q-122).
pub(crate) fn unseal_before_q236(
    key: &SecretBox<[u8; KEY]>,
    sealed: &[u8],
    about: &[u8],
) -> Result<SecretBox<Vec<u8>>, ()> {
    let (nonce, rest) = sealed.split_at_checked(NONCE_BEFORE).ok_or(())?;
    let cipher = XChaCha20Poly1305::new(key.expose_secret().into());

    let nonce: [u8; NONCE_BEFORE] = nonce.try_into().map_err(|_| ())?;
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
    use secrecy::SecretBox;

    use super::{KEY, fill, seal, unseal};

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
    fn a_seal_over_nothing_is_held_to_what_it_is_bound_to_and_to_its_tag() {
        // The vault's seal over every line seals nothing, bound to the lines
        // (Q-100): the tag is all there is of it, and has to be checked.
        let sealed = seal(&key(1), &[], b"every line").expect("sealed");
        assert!(unseal(&key(1), &sealed, b"every line").is_ok());
        assert!(unseal(&key(1), &sealed, b"every line but one").is_err());
        assert!(unseal(&key(2), &sealed, b"every line").is_err());
        for at in 0..sealed.len() {
            let mut edited = sealed.clone();
            edited[at] ^= 0x01;
            assert!(
                unseal(&key(1), &edited, b"every line").is_err(),
                "byte {at} changed and it opened"
            );
        }
        let mut zeroed = sealed.clone();
        let tag_at = zeroed.len() - 16;
        zeroed[tag_at..].fill(0);
        assert!(unseal(&key(1), &zeroed, b"every line").is_err());
        // And with nothing after the nonce but a tag of zeros.
        let mut bare = sealed[..12].to_vec();
        bare.extend_from_slice(&[0u8; 16]);
        assert!(unseal(&key(1), &bare, b"every line").is_err());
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
