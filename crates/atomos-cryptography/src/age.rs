// SPDX-License-Identifier: Apache-2.0

//! A key wrapped to an SSH Ed25519 key: age's construction for an
//! `ssh-ed25519` recipient (age-encryption.org/v1), under a label of the
//! caller's -- what the project vault's key is encrypted to each
//! administrator with (decision 0060).
//!
//! An ephemeral X25519 key agrees a secret with the point the recipient's
//! Ed25519 key maps to ([`crate::key`]'s Montgomery map); that secret is
//! tweaked by an X25519 scalar derived from the SSH key itself -- HKDF-SHA-256
//! over nothing, the key's wire encoding (RFC 8709) as the salt -- so that
//! the stanza is bound to that key and no other of the same point; and the
//! key HKDF-SHA-256 derives from the tweaked secret, salted with both public
//! points, encrypts the plaintext under ChaCha20-Poly1305 with a zero nonce,
//! which is sound because the key is never used twice. Only the holder of
//! the private half agrees the same secret.
//!
//! Moved here from the vault (decision 0074) with its calls and their order
//! unchanged: a stanza the vault wrote opens as it opened, which the vault's
//! pinned project vault proves. The phase-2 plan's item 3 replaces it by
//! HPKE.

#![expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]

use atomos_openssl::symm::Cipher;
use atomos_secret::{Buffer, SecretBox};

use crate::Refused;
use crate::key::agreement::{Agreeing, X25519};
use crate::key::{PrivateKey, PublicKey};
use crate::ssh::wire;

/// How long ChaCha20-Poly1305's tag is, which ends a stanza's body.
pub const TAG: usize = 16;

/// The one nonce a wrapping key encrypts with: each key encrypts once.
const NONCE: [u8; 12] = [0; 12];

atomos_error::error! {
    /// Why nothing was wrapped to a key.
    #[derive(Debug)]
    pub enum Error {
        /// The key is not an Ed25519 key, the one kind a stanza is for.
        #[error("the key is not an Ed25519 key")]
        NotEd25519,
        /// The key's bytes are no point of the curve: the neutral point, or a
        /// `y` the field's prime or above, which has no X25519 counterpart.
        #[error("the key's bytes are no point of the curve")]
        NoPoint,
        /// OpenSSL refused.
        #[error(transparent)]
        Refused(#[from] Refused),
    }
}

/// A plaintext wrapped to one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stanza {
    /// The ephemeral X25519 key's public point.
    pub share: Vec<u8>,
    /// The plaintext, encrypted, and its tag after it.
    pub body: Vec<u8>,
}

/// `plain`, wrapped to the Ed25519 key `recipient` under `label`: a new
/// stanza at every call, which [`unwrap`] opens with the private half and
/// the same label alone.
///
/// # Errors
///
/// [`Error::NotEd25519`] and [`Error::NoPoint`] for a key nothing is wrapped
/// to; [`Error::Refused`] where OpenSSL refuses.
pub fn wrap(recipient: &PublicKey, label: &[u8], plain: &[u8]) -> Result<Stanza, Error> {
    let point = recipient.montgomery()?;
    let blob = blob(recipient)?;
    let ephemeral = Agreeing::ephemeral()?;
    let share = ephemeral.public()?;
    let shared = ephemeral.agreed(&point)?;
    let wrapping = wrapping_key(&blob, label, &shared, &share, &point)?;
    let mut tag = [0u8; TAG];
    let mut body = atomos_openssl::symm::encrypt_aead(
        Cipher::chacha20_poly1305().map_err(Refused::from)?,
        wrapping.expose_secret(),
        Some(&NONCE),
        &[],
        plain,
        &mut tag,
    )
    .map_err(Refused::from)?;
    body.extend_from_slice(&tag);
    Ok(Stanza { share, body })
}

/// The plaintext of `stanza`, with `holder`'s Ed25519 key and the `label`
/// it was wrapped under, in secret memory; nothing where it does not
/// open -- another key's, another label's, or one changed. Why it does not
/// is said to nobody.
#[must_use]
pub fn unwrap(holder: &PrivateKey, label: &[u8], stanza: &Stanza) -> Option<Buffer> {
    let own = holder.montgomery().ok()?;
    let blob = blob(&holder.public().ok()?).ok()?;
    let (body, tag) = stanza
        .body
        .split_at_checked(stanza.body.len().checked_sub(TAG)?)?;
    let point = own.public().ok()?;
    let shared = own.agreed(&stanza.share).ok()?;
    let wrapping = wrapping_key(&blob, label, &shared, &stanza.share, &point).ok()?;
    // Opened straight into secret memory, room made first for the body and
    // a block of the cipher's.
    let cipher = Cipher::chacha20_poly1305().ok()?;
    let mut opened = Buffer::new();
    opened.resize(body.len() + cipher.block_size());
    let length = atomos_openssl::symm::decrypt_aead(
        cipher,
        wrapping.expose_secret(),
        Some(&NONCE),
        &[],
        body,
        tag,
        opened.expose_secret_mut(),
    )
    .ok()?;
    opened.truncate(length);
    Some(opened)
}

/// The key's wire encoding, as SSH writes an Ed25519 key (RFC 8709, section
/// 4): its name and its 32 bytes, each a string with its length in front.
fn blob(key: &PublicKey) -> Result<Vec<u8>, Error> {
    let point: [u8; wire::POINT] = key.raw()?.try_into().map_err(|_| Error::NotEd25519)?;
    Ok(wire::ed25519_blob(&point))
}

/// The key a stanza is encrypted with: the agreed secret tweaked by the SSH
/// key, then HKDF over it, salted with the ephemeral point and the
/// recipient's.
fn wrapping_key(
    blob: &[u8],
    label: &[u8],
    shared: &SecretBox<[u8; X25519]>,
    share: &[u8],
    point: &[u8],
) -> Result<SecretBox<[u8; X25519]>, Refused> {
    let mut tweak = SecretBox::new(Box::new([0u8; X25519]));
    atomos_openssl::kdf::hkdf(
        atomos_openssl::md::Md::sha256(),
        &[],
        Some(blob),
        Some(label),
        tweak.expose_secret_mut(),
    )?;
    let tweak = Agreeing::from_scalar(tweak.expose_secret())?;
    let tweaked = tweak.agreed(shared.expose_secret())?;
    let mut salt = share.to_vec();
    salt.extend_from_slice(point);
    let mut key = SecretBox::new(Box::new([0u8; X25519]));
    atomos_openssl::kdf::hkdf(
        atomos_openssl::md::Md::sha256(),
        tweaked.expose_secret(),
        Some(&salt),
        Some(label),
        key.expose_secret_mut(),
    )?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use atomos_openssl::ec::EcGroup;
    use atomos_openssl::nid::Nid;
    use atomos_openssl::pkey::{Id, PKey};

    use super::{Error, Stanza, TAG, blob, unwrap, wrap};
    use crate::key::{PrivateKey, PublicKey};

    /// The label the project vault wraps its key under.
    const LABEL: &[u8] = b"atomos vault recipient ssh-ed25519";

    /// The seed of the administrator's key of the vault's pinned fixtures
    /// (`atomos-vault/tests/fixtures/known/administrator.key`).
    const SEED: &str = "951f8a9e600a5fc5af976c42e4ec974b9ad27c15bd290d049b838bfbd9ed0dfc";

    fn private(seed: &str) -> PrivateKey {
        PrivateKey {
            key: PKey::private_key_from_raw_bytes(
                &atomos_hexadecimal::decode::<Vec<u8>>(seed).expect("hex"),
                Id::ED25519,
            )
            .expect("a key"),
        }
    }

    fn public_of(key: &PrivateKey) -> PublicKey {
        key.public().expect("its public half")
    }

    #[test]
    fn the_pinned_project_vault_s_stanza_opens_to_the_key_an_independent_implementation_gives() {
        // The stanza of `fixtures/known/project.vault`, written by the vault
        // before the move; its plaintext as Python's `cryptography` opened
        // it, by the same construction written out step by step. The tag
        // verifying is the proof that every derivation is byte for byte
        // the one before.
        let stanza = Stanza {
            share: atomos_hexadecimal::decode::<Vec<u8>>(
                "fa9c2aa0397a2e81adf137faa2dde4554ecfd816b0d3464b1c9a7ab552b6062d",
            )
            .expect("hex"),
            body: atomos_hexadecimal::decode::<Vec<u8>>(
                "47f4eb6cb258b11b4921cd50c8cd1c8e87c51df5fdff5a3587327a92f2237710\
                 d5111137da49672f32f7310a5dc9491e",
            )
            .expect("hex"),
        };
        let opened = unwrap(&private(SEED), LABEL, &stanza).expect("it opens");
        assert_eq!(
            atomos_hexadecimal::encode(opened.expose_secret()),
            "f2ede98408e83e02fb26700735f342f70e0316c82899d748d9e29bb8696fe921"
        );
        assert!(
            unwrap(&private(SEED), b"another label", &stanza).is_none(),
            "another label opens nothing"
        );
    }

    #[test]
    fn the_blob_is_the_key_as_ssh_writes_it() {
        // ssh-keygen -l said this fingerprint of the fixture's public key:
        // SHA-256 over the blob, base64.
        let blob = blob(&public_of(&private(SEED))).expect("a blob");
        assert_eq!(blob.len(), 51);
        assert_eq!(
            crate::base64::encode(&crate::digest::content(&blob)),
            "G7dt1Vb9/bm0etSkq8xoSvbJU8+rqUgqtGbiJI4W72s="
        );
    }

    #[test]
    fn what_is_wrapped_to_a_key_opens_with_its_private_half_alone() {
        let holder = PrivateKey {
            key: PKey::generate_ed25519().expect("a key"),
        };
        let other = PrivateKey {
            key: PKey::generate_ed25519().expect("another"),
        };
        let plain = [9u8; 32];
        let stanza = wrap(&public_of(&holder), LABEL, &plain).expect("wrapped");
        assert_eq!(stanza.share.len(), 32);
        assert_eq!(stanza.body.len(), plain.len() + TAG);
        let opened = unwrap(&holder, LABEL, &stanza).expect("it opens");
        assert_eq!(opened.expose_secret(), plain);
        assert!(
            unwrap(&other, LABEL, &stanza).is_none(),
            "another key opens nothing"
        );
        // Twice wrapped, twice another stanza.
        assert_ne!(
            wrap(&public_of(&holder), LABEL, &plain).expect("again"),
            stanza
        );
    }

    #[test]
    fn a_stanza_changed_or_cut_opens_nothing() {
        let holder = PrivateKey {
            key: PKey::generate_ed25519().expect("a key"),
        };
        let stanza = wrap(&public_of(&holder), LABEL, &[9; 32]).expect("wrapped");
        let mut changed = stanza.clone();
        changed.body[0] ^= 1;
        assert!(unwrap(&holder, LABEL, &changed).is_none());
        let cut = Stanza {
            share: stanza.share.clone(),
            body: stanza.body[..10].to_vec(),
        };
        assert!(unwrap(&holder, LABEL, &cut).is_none());
        let empty = Stanza {
            share: stanza.share.clone(),
            body: Vec::new(),
        };
        assert!(unwrap(&holder, LABEL, &empty).is_none());
        let no_point = Stanza {
            share: vec![0; 3],
            body: stanza.body,
        };
        assert!(unwrap(&holder, LABEL, &no_point).is_none());
    }

    #[test]
    fn nothing_is_wrapped_to_a_key_of_another_kind_or_to_no_point() {
        let p384 = EcGroup::from_curve_name(Nid::SECP384R1)
            .and_then(|group| PKey::generate_ec(&group))
            .expect("a P-384 key");
        let p384 = PrivateKey { key: p384 };
        let refused = wrap(&public_of(&p384), LABEL, b"plain").expect_err("refused");
        assert!(matches!(refused, Error::NotEd25519));
        assert_eq!(refused.to_string(), "the key is not an Ed25519 key");
        let stanza = wrap(&public_of(&private(SEED)), LABEL, b"plain").expect("wrapped");
        assert!(unwrap(&p384, LABEL, &stanza).is_none());
        let mut one = [0u8; 32];
        one[0] = 1;
        let neutral = PublicKey {
            key: PKey::public_key_from_raw_bytes(&one, Id::ED25519).expect("a key"),
        };
        let refused = wrap(&neutral, LABEL, b"plain").expect_err("refused");
        assert!(matches!(refused, Error::NoPoint));
        assert_eq!(
            refused.to_string(),
            "the key's bytes are no point of the curve"
        );
    }

    #[test]
    fn what_openssl_refused_is_said_in_its_words() {
        let stack =
            atomos_openssl::bn::BigNum::from_hex_str("not hexadecimal").expect_err("refused");
        let words = stack.to_string();
        let error = Error::from(crate::Refused::from(stack));
        assert_eq!(error.to_string(), words);
    }
}
