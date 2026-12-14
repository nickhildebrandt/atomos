// SPDX-License-Identifier: Apache-2.0

//! atomos's own seal under a long-lived key: AES-256-GCM-SIV (RFC 8452,
//! Q-236), a fresh random nonce in front of what is sealed and the tag after
//! it, bound to what it belongs to -- and the cipher before it,
//! XChaCha20-Poly1305, read alone until 1.0 (EX-7).
//!
//! Moved here from the vault (decision 0074), byte for byte: a vault sealed
//! before opens as it did, and what is sealed now is what was sealed.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use openssl::cipher::Cipher;
use openssl::cipher_ctx::CipherCtx;
use secrecy::{ExposeSecret as _, SecretBox};

use crate::secret::{KEY, Key};
use crate::{policy, random};

/// Why a sealing did not open: deliberately nothing more (see [`unseal`]).
#[derive(Debug, thiserror::Error)]
#[error("the sealing did not open")]
pub struct Shut;

/// The cipher, as OpenSSL fetches it: the policy's ([`policy::SEAL`]).
pub const CIPHER: &str = policy::SEAL.aead.word();

/// How long a nonce is, in bytes: the policy's, AES-256-GCM-SIV's 96 bits
/// (RFC 8452).
///
/// Random, with no counter and no state, which a file rewritten by several
/// tools over years should not have to keep: the mode is misuse-resistant, so
/// a nonce that came up twice tells only that one secret was sealed twice
/// under it, never the key -- the property the 192 bits of the cipher before
/// it were chosen for, by another road (Q-236).
pub const NONCE: usize = policy::SEAL.nonce;

/// How long the tag is, in bytes, after the sealed bytes: the policy's.
pub const TAG: usize = policy::SEAL.tag;

// The key every seal takes is the cipher's: a policy that named a cipher of
// another key length would not build.
const _: () = assert!(policy::SEAL.aead.key() == KEY);

/// The nonce of the cipher a vault was sealed with before Q-236,
/// XChaCha20-Poly1305: 192 bits.
pub const NONCE_BEFORE: usize = 24;

/// Why nothing was sealed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The OpenSSL linked has no AES-256-GCM-SIV.
    #[error("this OpenSSL has no AES-256-GCM-SIV, which 3.2 and later have: {why}")]
    Uncipherable {
        /// What OpenSSL said.
        why: crate::Refused,
    },
    /// No nonce could be made.
    #[error(transparent)]
    Unrandom(#[from] random::Unavailable),
    /// The cipher refused.
    #[error("the secret could not be sealed")]
    Unsealed,
}

/// AES-256-GCM-SIV, OpenSSL's since 3.2.
fn cipher() -> Result<Cipher, Error> {
    Cipher::fetch(None, CIPHER, None).map_err(|why| Error::Uncipherable { why: why.into() })
}

/// Seal `plain` under `key`, with a fresh nonce in front of it and the tag
/// after it, bound to `about`.
///
/// The one thing this module decides that is not an algorithm: every sealing
/// is bound to something that says *where it belongs* -- an entry to its own
/// name, the master key to the header it sits under. So a line moved between
/// vaults, or a name changed in an editor, fails to open rather than opening
/// as something else.
///
/// # Errors
///
/// [`Error`]: no cipher, no nonce, or a cipher that refused.
pub fn seal(key: &Key, plain: &[u8], about: &[u8]) -> Result<Vec<u8>, Error> {
    let nonce = random::public_array::<NONCE>()?;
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
    sealed.map_err(|_| Error::Unsealed)
}

/// Open what [`seal`] sealed. The error says nothing about why.
///
/// Deliberately: a caller turns this into the message that fits -- a wrong
/// passphrase for the master key, an edited file for an entry -- and the
/// difference between "the key is wrong" and "the bytes are wrong" is not
/// something to tell whoever is holding the file.
///
/// # Errors
///
/// [`Shut`], whatever kept it shut.
pub fn unseal(key: &Key, sealed: &[u8], about: &[u8]) -> Result<SecretBox<Vec<u8>>, Shut> {
    let (nonce, rest) = sealed.split_at_checked(NONCE).ok_or(Shut)?;
    let (body, tag) = rest
        .split_at_checked(rest.len().checked_sub(TAG).ok_or(Shut)?)
        .ok_or(Shut)?;
    let cipher = cipher().map_err(|_| Shut)?;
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
    opened.map_err(|_| Shut)?;
    Ok(plain)
}

/// Open something sealed with the cipher a vault had before Q-236,
/// XChaCha20-Poly1305, its 192-bit nonce in front: read by the vault's
/// conversion alone, which seals it again, and by an open that says a vault
/// is in that form. The one place the `RustCrypto` crate stays, until 1.0
/// (Q-122, EX-7).
///
/// # Errors
///
/// [`Shut`], whatever kept it shut.
pub fn unseal_before_q236(
    key: &Key,
    sealed: &[u8],
    about: &[u8],
) -> Result<SecretBox<Vec<u8>>, Shut> {
    let (nonce, rest) = sealed.split_at_checked(NONCE_BEFORE).ok_or(Shut)?;
    let cipher = XChaCha20Poly1305::new(key.expose_secret().into());

    let nonce: [u8; NONCE_BEFORE] = nonce.try_into().map_err(|_| Shut)?;
    let plain = cipher
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: rest,
                aad: about,
            },
        )
        .map_err(|_| Shut)?;
    Ok(SecretBox::new(Box::new(plain)))
}

#[cfg(test)]
mod tests {
    use secrecy::SecretBox;

    use super::{NONCE_BEFORE, seal, unseal, unseal_before_q236};
    use crate::secret::{KEY, Key};

    fn key(byte: u8) -> Key {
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

    #[test]
    fn what_was_sealed_before_q236_opens_bound_to_what_it_was_bound_to() {
        use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
        use chacha20poly1305::{XChaCha20Poly1305, XNonce};
        use secrecy::ExposeSecret as _;

        let nonce = [9u8; NONCE_BEFORE];
        let mut sealed = nonce.to_vec();
        sealed.extend(
            XChaCha20Poly1305::new((&[1u8; KEY]).into())
                .encrypt(
                    &XNonce::from(nonce),
                    Payload {
                        msg: b"a secret",
                        aad: b"its name",
                    },
                )
                .expect("sealed"),
        );
        let opened = unseal_before_q236(&key(1), &sealed, b"its name").expect("opened");
        assert_eq!(opened.expose_secret().as_slice(), b"a secret");
        assert!(unseal_before_q236(&key(1), &sealed, b"another name").is_err());
        assert!(unseal_before_q236(&key(2), &sealed, b"its name").is_err());
        assert!(unseal_before_q236(&key(1), &sealed[..NONCE_BEFORE - 1], b"its name").is_err());
        // And the cipher of today does not open it, nor it the cipher of today.
        assert!(unseal(&key(1), &sealed, b"its name").is_err());
        let today = seal(&key(1), b"a secret", b"its name").expect("sealed");
        assert!(unseal_before_q236(&key(1), &today, b"its name").is_err());
    }

    #[test]
    fn a_refusal_says_what_refused() {
        assert_eq!(
            super::Error::Unsealed.to_string(),
            "the secret could not be sealed"
        );
        let said = super::Error::Uncipherable {
            why: openssl::error::ErrorStack::get().into(),
        }
        .to_string();
        assert!(
            said.starts_with("this OpenSSL has no AES-256-GCM-SIV"),
            "{said}"
        );
        assert_eq!(super::Shut.to_string(), "the sealing did not open");
    }
}
