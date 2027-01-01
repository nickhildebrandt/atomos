// SPDX-License-Identifier: Apache-2.0

//! The one wrap of a key to a recovery key (23-credentialsync item 7; its
//! addenda coretech-r4 and simpler-r29): every key atomos wraps to a person's
//! recovery code or to the project's recovery key goes through here, and is
//! opened only by typing the code again. A wrap is atomos-cryptography's one
//! ([`atomos_cryptography::hpke::wrap`]), to the HPKE recipient key of the
//! identity the code derives for its scope ([`KeyName::Identity`],
//! [`atomos_cryptography::identity`]: one HPKE key a code and scope, whatever
//! is wrapped to it), under an `info` that names
//! this wrap, the code's kind, its scope and the caller's purpose -- `atomos
//! recovery wrap v1`, each part after it led by a naught byte -- so that a wrap
//! opens for the code of its kind and scope alone, and for the use it was made
//! for alone. The wrapped bytes are the cryptography crate's one form, read by
//! its one reader; this crate keeps no form or reader of its own.
//!
//! The recovery key's public half ([`Recipient`]) is all a wrapper holds:
//! derived from the code where the code is made, kept beside what it
//! protects, and checked against the code by the one verification
//! ([`crate::Code::verify`] of [`Wrapping`]).

use std::marker::PhantomData;

use atomos_cryptography::Refused;
use atomos_cryptography::hpke::{self, PUBLIC_KEY, PublicKey, Wrapped};
use atomos_cryptography::identity::Identity;
use atomos_secret::Key;

use crate::code::{Code, Construction, KeyName, Scope};
use crate::kind::{Kind, KindName};

/// The label every recovery wrap's `info` begins with.
const LABEL: &str = "atomos recovery wrap v1";

/// The public half of the key pair a recovery code of the kind `K` derives
/// for its scope: what a key is wrapped to.
pub struct Recipient<K: Kind> {
    public: PublicKey,
    scope: Scope,
    kind: PhantomData<fn() -> K>,
}

impl<K: Kind> Clone for Recipient<K> {
    fn clone(&self) -> Self {
        Self {
            public: self.public.clone(),
            scope: self.scope.clone(),
            kind: PhantomData,
        }
    }
}

impl<K: Kind> std::fmt::Debug for Recipient<K> {
    /// Its kind and scope.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Recipient")
            .field("kind", &K::NAME)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

atomos_error::error! {
    /// Why a code opened no key wrapped to its recovery key.
    #[derive(Debug)]
    pub enum Unwrapped {
        /// The code's key pair could not be derived.
        #[error("the recovery code's key could not be derived")]
        Refused(#[source] Refused),
        /// The wrap does not open with this code: another code, kind, scope or
        /// purpose made it, or it was changed.
        #[error(
            "this {kind} does not open the key: it was wrapped to another code, for another scope or \
             another use, or changed since"
        )]
        Unopened {
            /// The code's kind.
            kind: KindName,
        },
    }
}

impl<K: Kind> Recipient<K> {
    /// The recovery key of `scope` whose public half `bytes` are, as it was
    /// kept: [`PUBLIC_KEY`] bytes of the suite's.
    ///
    /// # Errors
    ///
    /// [`Refused`] where they are no such key.
    pub fn read(scope: Scope, bytes: &[u8]) -> Result<Self, Refused> {
        Ok(Self {
            public: PublicKey::read(bytes)?,
            scope,
            kind: PhantomData,
        })
    }

    /// Its public half's bytes, as it is kept.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.public.bytes()
    }

    /// What it opens.
    #[must_use]
    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    /// `key` wrapped to it for `purpose`: the caller's name of the use,
    /// which the opening names again.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL refused.
    pub fn wrap(&self, purpose: &[u8], key: &Key) -> Result<Wrapped, Refused> {
        hpke::wrap(&self.public, &info(K::NAME, &self.scope, purpose), key)
    }
}

impl<K: Kind> Code<K> {
    /// The recovery key this code makes for `scope`: the public half a key
    /// is wrapped to.
    ///
    /// # Errors
    ///
    /// [`Refused`] where the key pair could not be derived.
    pub fn recipient(&self, scope: &Scope) -> Result<Recipient<K>, Refused> {
        Ok(Recipient {
            public: self.holder(scope)?.recipient().public_key().clone(),
            scope: scope.clone(),
            kind: PhantomData,
        })
    }

    /// The key `wrapped` holds for `purpose`, opened by this code for
    /// `scope`.
    ///
    /// # Errors
    ///
    /// [`Unwrapped::Unopened`] where it was wrapped to another code, kind
    /// or scope, for another purpose, or changed; [`Unwrapped::Refused`]
    /// where the key pair could not be derived.
    pub fn unwrap(
        &self,
        scope: &Scope,
        purpose: &[u8],
        wrapped: &Wrapped,
    ) -> Result<Key, Unwrapped> {
        let holder = self.holder(scope).map_err(Unwrapped::Refused)?;
        hpke::unwrap(holder.recipient(), &info(K::NAME, scope, purpose), wrapped)
            .map_err(|_| Unwrapped::Unopened { kind: K::NAME })
    }

    /// The identity this code derives for `scope`, whose HPKE recipient
    /// key opens what is wrapped to the code.
    fn holder(&self, scope: &Scope) -> Result<Identity, Refused> {
        let seed = self.seed(scope, KeyName::Identity)?;
        Identity::from_seed(&seed).map_err(|unmade| unmade.why)
    }
}

/// The construction a recovery key is verified by: the HPKE recipient key
/// of the identity the code's seed makes, its public half's bytes.
#[derive(Debug)]
pub enum Wrapping {}

impl Construction for Wrapping {
    const KEY: KeyName = KeyName::Identity;
    type Public = Box<[u8; PUBLIC_KEY]>;
    type Error = Refused;

    fn public(seed: &Key) -> Result<Self::Public, Refused> {
        let identity = Identity::from_seed(seed).map_err(|unmade| unmade.why)?;
        let mut public = Box::new([0u8; PUBLIC_KEY]);
        public.copy_from_slice(identity.recipient().public_key().bytes());
        Ok(public)
    }
}

/// The `info` of a wrap to a code of `kind` for `scope` and `purpose`.
fn info(kind: KindName, scope: &Scope, purpose: &[u8]) -> Vec<u8> {
    let scope = scope.to_string();
    let mut info = LABEL.as_bytes().to_vec();
    for part in [kind.word().as_bytes(), scope.as_bytes(), purpose] {
        info.push(0);
        info.extend_from_slice(part);
    }
    info
}

#[cfg(test)]
mod tests;
