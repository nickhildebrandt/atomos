// SPDX-License-Identifier: Apache-2.0

//! The vault's key, encrypted to one administrator's public key: age's
//! construction for an SSH Ed25519 recipient (age-encryption.org/v1,
//! `ssh-ed25519`), which `atomos-cryptography` makes ([`age`], decision
//! 0060) -- X25519, HKDF-SHA-256 and ChaCha20-Poly1305 -- under the vault's
//! own label.
//!
//! An ephemeral X25519 key agrees a secret with the point the
//! administrator's key maps to; that secret is tweaked by one derived from
//! the SSH key itself, so that the stanza is bound to that key and no other
//! of the same point; and the key HKDF derives from it, salted with both
//! public points, encrypts the vault's key. Only the holder of the private
//! half agrees the same secret.

use atomos_cryptography::age;
use atomos_secret::SecretBox;

use super::key::{PrivateKey, PublicKey};
use super::{Error, unusable};

/// The vault's key, encrypted to one administrator: the ephemeral X25519
/// key's public point, and the vault's key encrypted with its tag.
pub(crate) use atomos_cryptography::age::Stanza;

/// What every derivation of a stanza is made under, so that it is no key
/// another use of the same secret could give.
const LABEL: &[u8] = b"atomos vault recipient ssh-ed25519";

/// How long the vault's key is, in bytes.
pub(crate) const KEY: usize = 32;

/// What wrapping the vault's key to an administrator could not do.
const WRAPPING: &str = "the vault's key could not be encrypted to an administrator";

/// `key`, encrypted to `recipient`.
pub(crate) fn wrap(recipient: &PublicKey, key: &SecretBox<[u8; KEY]>) -> Result<Stanza, Error> {
    wrapped(recipient, LABEL, key.expose_secret())
}

/// `key`, encrypted to `recipient` under `label`, a use of its own beside
/// the vault's key: a device's unlock key escrowed (D-20261224-0120).
pub(crate) fn wrap_under(
    recipient: &PublicKey,
    label: &[u8],
    key: &SecretBox<[u8; KEY]>,
) -> Result<Stanza, Error> {
    wrapped(recipient, label, key.expose_secret())
}

/// `plain`, encrypted to `recipient` under `label`: what [`wrap`] does with
/// a key.
fn wrapped(recipient: &PublicKey, label: &[u8], plain: &[u8]) -> Result<Stanza, Error> {
    let key = atomos_cryptography::key::PublicKey::ed25519(recipient.raw())
        .map_err(unusable(WRAPPING))?;
    age::wrap(&key, label, plain).map_err(unwrappable)
}

/// Why nothing was wrapped to an administrator's key, in the vault's
/// words: bytes that are no point are the key's fault, anything else the
/// machine's.
fn unwrappable(error: age::Error) -> Error {
    match error {
        age::Error::NoPoint => Error::Key {
            why: "its bytes are no point of the curve".to_owned(),
        },
        other => Error::Unusable {
            what: format!("{WRAPPING}: {}", atomos_error::said(&other)),
        },
    }
}

/// The vault's key out of `stanza`, with `holder`'s private key; nothing
/// where it does not open -- another key's, or one changed.
pub(crate) fn unwrap(holder: &PrivateKey, stanza: &Stanza) -> Option<SecretBox<[u8; KEY]>> {
    unwrap_under(holder, LABEL, stanza)
}

/// The key out of `stanza` wrapped under `label`, with `holder`'s private
/// key: what [`wrap_under`] wrapped, nothing where it does not open.
pub(crate) fn unwrap_under(
    holder: &PrivateKey,
    label: &[u8],
    stanza: &Stanza,
) -> Option<SecretBox<[u8; KEY]>> {
    let opened = age::unwrap(holder.key(), label, stanza)?;
    let mut key = SecretBox::new(Box::new([0u8; KEY]));
    if opened.expose_secret().len() != KEY {
        return None;
    }
    key.expose_secret_mut()
        .copy_from_slice(opened.expose_secret());
    Some(key)
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::age;
    use atomos_secret::SecretBox;

    use super::{KEY, LABEL, Stanza, unwrap, unwrappable, wrap, wrapped};
    use crate::administrator::{Error, PrivateKey, PublicKey};

    /// Verifies: REQ-VAULT-171, REQ-VAULT-168. Technique: partition. Oracle: relation.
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

    /// Verifies: REQ-VAULT-171. Technique: partition. Oracle: specification.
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
        // What opens and is not a key of the vault's length is no key.
        let short = wrapped(&holder.public().expect("public"), LABEL, &[1; 16]).expect("wrapped");
        assert!(unwrap(&holder, &short).is_none());
    }

    /// Verifies: REQ-VAULT-171. Technique: partition, fault-injection. Oracle: specification.
    #[test]
    fn a_key_whose_bytes_are_no_point_is_said_to_be_the_key_s_fault() {
        // y = 1, the neutral point, maps to no X25519 point.
        let neutral = PublicKey::read(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
        .expect("a key line");
        let refused = wrapped(&neutral, LABEL, &[1; KEY]).expect_err("refused");
        assert!(
            matches!(&refused, Error::Key { why } if why == "its bytes are no point of the curve"),
            "{refused:?}"
        );
        // Anything else the cryptography refuses is the machine's.
        let said = unwrappable(age::Error::NotEd25519);
        assert!(
            matches!(&said, Error::Unusable { what } if what
                == "the vault's key could not be encrypted to an administrator: the key is not an \
                    Ed25519 key"),
            "{said:?}"
        );
    }
}
