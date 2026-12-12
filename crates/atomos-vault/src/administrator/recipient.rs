// SPDX-License-Identifier: Apache-2.0

//! The vault's key, encrypted to one administrator's public key: age's
//! construction for an SSH Ed25519 recipient (age-encryption.org/v1,
//! `ssh-ed25519`), with OpenSSL's X25519, HKDF-SHA-256 and
//! ChaCha20-Poly1305 (decision 0060).
//!
//! An ephemeral X25519 key agrees a secret with the point the
//! administrator's key maps to; that secret is tweaked by one derived from
//! the SSH key itself, so that the stanza is bound to that key and no other
//! of the same point; and the key HKDF derives from it, salted with both
//! public points, encrypts the vault's key. Only the holder of the private
//! half agrees the same secret.

use openssl::derive::Deriver;
use openssl::pkey::{Id, PKey, Private};
use openssl::symm::Cipher;
use secrecy::{ExposeSecret as _, SecretBox};

use super::key::{PrivateKey, PublicKey};
use super::{Error, unusable};

/// What every derivation of a stanza is made under, so that it is no key
/// another use of the same secret could give.
const LABEL: &[u8] = b"atomos vault recipient ssh-ed25519";

/// How long the vault's key is, in bytes.
pub(crate) const KEY: usize = 32;

/// How long ChaCha20-Poly1305's tag is.
const TAG: usize = 16;

/// The vault's key, encrypted to one administrator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Stanza {
    /// The ephemeral X25519 key's public point.
    pub(crate) share: Vec<u8>,
    /// The vault's key, encrypted, and its tag.
    pub(crate) body: Vec<u8>,
}

/// `key`, encrypted to `recipient`.
pub(crate) fn wrap(recipient: &PublicKey, key: &SecretBox<[u8; KEY]>) -> Result<Stanza, Error> {
    wrapped(recipient, key.expose_secret())
}

/// `plain`, encrypted to `recipient`: what [`wrap`] does with a key.
fn wrapped(recipient: &PublicKey, plain: &[u8]) -> Result<Stanza, Error> {
    let point = recipient.recipient()?;
    let wrapped = (|| {
        let ephemeral = PKey::generate_x25519()?;
        let share = ephemeral.raw_public_key()?;
        let shared = agreed(&ephemeral, &point)?;
        let wrapping = wrapping_key(recipient, &shared, &share, &point)?;
        let mut tag = [0u8; TAG];
        let mut body = openssl::symm::encrypt_aead(
            Cipher::chacha20_poly1305(),
            wrapping.expose_secret(),
            Some(&[0u8; 12]),
            &[],
            plain,
            &mut tag,
        )?;
        body.extend_from_slice(&tag);
        Ok::<_, openssl::error::ErrorStack>(Stanza { share, body })
    })();
    wrapped.map_err(unusable(
        "the vault's key could not be encrypted to an administrator",
    ))
}

/// The vault's key out of `stanza`, with `holder`'s private key; nothing
/// where it does not open -- another key's, or one changed.
pub(crate) fn unwrap(holder: &PrivateKey, stanza: &Stanza) -> Option<SecretBox<[u8; KEY]>> {
    let own = holder.recipient().ok()?;
    let public = holder.public().ok()?;
    let (body, tag) = stanza
        .body
        .split_at_checked(stanza.body.len().checked_sub(TAG)?)?;
    let opened = (|| {
        let point = own.raw_public_key()?;
        let shared = agreed(&own, &stanza.share)?;
        let wrapping = wrapping_key(&public, &shared, &stanza.share, &point)?;
        openssl::symm::decrypt_aead(
            Cipher::chacha20_poly1305(),
            wrapping.expose_secret(),
            Some(&[0u8; 12]),
            &[],
            body,
            tag,
        )
    })()
    .ok()?;
    let opened = SecretBox::new(Box::new(opened));
    let mut key = SecretBox::new(Box::new([0u8; KEY]));
    if opened.expose_secret().len() != KEY {
        return None;
    }
    secrecy::ExposeSecretMut::expose_secret_mut(&mut key).copy_from_slice(opened.expose_secret());
    Some(key)
}

/// The secret `own` agrees with the X25519 point `theirs`.
fn agreed(
    own: &PKey<Private>,
    theirs: &[u8],
) -> Result<SecretBox<Vec<u8>>, openssl::error::ErrorStack> {
    let theirs = PKey::public_key_from_raw_bytes(theirs, Id::X25519)?;
    let mut deriver = Deriver::new(own)?;
    deriver.set_peer(&theirs)?;
    Ok(SecretBox::new(Box::new(deriver.derive_to_vec()?)))
}

/// The key a stanza is encrypted with: the agreed secret tweaked by the SSH
/// key, then HKDF over it, salted with the ephemeral point and the
/// recipient's.
fn wrapping_key(
    recipient: &PublicKey,
    shared: &SecretBox<Vec<u8>>,
    share: &[u8],
    point: &[u8],
) -> Result<SecretBox<[u8; KEY]>, openssl::error::ErrorStack> {
    let mut tweak = SecretBox::new(Box::new([0u8; KEY]));
    openssl::kdf::hkdf(
        openssl::md::Md::sha256(),
        &[],
        Some(&recipient.blob()),
        Some(LABEL),
        openssl::kdf::HkdfMode::ExtractAndExpand,
        None,
        secrecy::ExposeSecretMut::expose_secret_mut(&mut tweak),
    )?;
    let tweak = PKey::private_key_from_raw_bytes(tweak.expose_secret(), Id::X25519)?;
    let tweaked = agreed(&tweak, shared.expose_secret())?;
    let mut salt = share.to_vec();
    salt.extend_from_slice(point);
    let mut key = SecretBox::new(Box::new([0u8; KEY]));
    openssl::kdf::hkdf(
        openssl::md::Md::sha256(),
        tweaked.expose_secret(),
        Some(&salt),
        Some(LABEL),
        openssl::kdf::HkdfMode::ExtractAndExpand,
        None,
        secrecy::ExposeSecretMut::expose_secret_mut(&mut key),
    )?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use secrecy::{ExposeSecret as _, SecretBox};

    use super::{KEY, Stanza, unwrap, wrap, wrapped};
    use crate::administrator::PrivateKey;

    #[test]
    fn the_key_wrapped_to_an_administrator_opens_with_theirs_alone() {
        let holder = PrivateKey::generate().expect("a key");
        let other = PrivateKey::generate().expect("another");
        let key = SecretBox::new(Box::new([9u8; KEY]));
        let stanza = wrap(&holder.public().expect("public"), &key).expect("wrapped");
        assert_eq!(stanza.share.len(), 32);
        assert_eq!(stanza.body.len(), KEY + 16);
        let opened = unwrap(&holder, &stanza).expect("it opens");
        assert_eq!(opened.expose_secret(), key.expose_secret());
        assert!(
            unwrap(&other, &stanza).is_none(),
            "another key opens nothing"
        );
        // Twice wrapped, twice another stanza.
        assert_ne!(
            wrap(&holder.public().expect("public"), &key).expect("again"),
            stanza
        );
    }

    #[test]
    fn a_stanza_changed_or_cut_opens_nothing() {
        let holder = PrivateKey::generate().expect("a key");
        let key = SecretBox::new(Box::new([9u8; KEY]));
        let stanza = wrap(&holder.public().expect("public"), &key).expect("wrapped");
        let mut changed = stanza.clone();
        changed.body[0] ^= 1;
        assert!(unwrap(&holder, &changed).is_none());
        let cut = Stanza {
            share: stanza.share.clone(),
            body: stanza.body[..10].to_vec(),
        };
        assert!(unwrap(&holder, &cut).is_none());
        let empty = Stanza {
            share: stanza.share.clone(),
            body: Vec::new(),
        };
        assert!(unwrap(&holder, &empty).is_none());
        let no_point = Stanza {
            share: vec![0; 3],
            body: stanza.body,
        };
        assert!(unwrap(&holder, &no_point).is_none());
        // What opens and is not a key of the vault's length is no key.
        let short = wrapped(&holder.public().expect("public"), &[1; 16]).expect("wrapped");
        assert!(unwrap(&holder, &short).is_none());
    }
}
