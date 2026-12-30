// SPDX-License-Identifier: Apache-2.0

//! A device's usage key as the signer of atomos's notes: the ledger's second
//! [`Signer`], beside the composite's software key (`atomos_ledger::key`, the
//! coordinator's ruling of 2026-12-28 on the device identity, as proposed
//! for M18.4).
//!
//! Its type is the ledger's ECDSA type ([`atomos_ledger::key::ecdsa_key`]),
//! its signature the usage key's ECDSA over the namespace's context and the
//! note's text ([`atomos_ledger::key::ecdsa_message`]), made in the state
//! its two approvals show ([`usage::sign`]). The signature is P-384's alone
//! -- P-256's where the TPM has no P-384 --, as CONTRIBUTING §4 allows for
//! a key inside a TPM.
//!
//! D-20261224-1337's second, quantum-safe signature belongs to the proofs
//! of two devices' first contact, and those carry it: the plane's key
//! custody keeps it (roadmap M9.25, 09-planekeys1). A note is no such
//! proof, so its signature is this ECDSA alone, beside the composite's
//! type and never in place of it on a first contact's proof.

use atomos_cryptography::signature::Namespace;
use atomos_cryptography::tpm::Tpm;
use atomos_ledger::key::{Refused, Signer, ecdsa_key, ecdsa_message};

use crate::Error;
use crate::key::KeyBlob;
use crate::parent::StorageParent;
use crate::usage::{self, Approved, Approvers};

/// A usage key that signs notes, named as its verifier key names it.
///
/// D-20261224-1337's second, quantum-safe signature belongs to the proofs
/// of two devices' first contact, and those carry it (roadmap M9.25,
/// 09-planekeys1). A note is no such proof, so its signature is this
/// ECDSA alone, beside the composite's type and never in place of it on a
/// first contact's proof.
pub struct NoteSigner<'a> {
    /// The key's name.
    name: String,
    /// Its signature type and public key.
    key: Vec<u8>,
    /// The TPM it is in.
    tpm: &'a mut Tpm,
    /// The storage parent it is under.
    parent: &'a StorageParent,
    /// The key.
    blob: &'a KeyBlob,
    /// The signers whose approval it signs under.
    approvers: &'a Approvers,
    /// The state its two approvals show.
    approved: Approved<'a>,
}

impl std::fmt::Debug for NoteSigner<'_> {
    /// Its name and key; the TPM's context is no text.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NoteSigner")
            .field("name", &self.name)
            .field("key", &atomos_hexadecimal::encode(&self.key))
            .finish_non_exhaustive()
    }
}

impl<'a> NoteSigner<'a> {
    /// The usage key `blob` under `parent`, held to `approvers`, signing in
    /// the state `approved` shows, its notes' signatures named `name`.
    ///
    /// # Errors
    ///
    /// [`Error::NoteName`] where `name` names no key of a note, and as
    /// [`usage::check`] refuses the key.
    pub fn new(
        name: &str,
        tpm: &'a mut Tpm,
        parent: &'a StorageParent,
        blob: &'a KeyBlob,
        approvers: &'a Approvers,
        approved: Approved<'a>,
    ) -> Result<Self, Error> {
        if !atomos_ledger::note::named(name) {
            return Err(Error::NoteName {
                name: name.to_owned(),
            });
        }
        let public = usage::check(tpm, parent, blob, approvers)?;
        Ok(Self {
            name: name.to_owned(),
            key: ecdsa_key(public.curve, &public.spki),
            tpm,
            parent,
            blob,
            approvers,
            approved,
        })
    }
}

impl Signer for NoteSigner<'_> {
    fn name(&self) -> &str {
        &self.name
    }

    fn key(&self) -> Vec<u8> {
        self.key.clone()
    }

    fn sign(&mut self, namespace: Namespace, text: &[u8]) -> Result<Vec<u8>, Refused> {
        usage::sign(
            self.tpm,
            self.parent,
            self.blob,
            self.approvers,
            self.approved,
            &ecdsa_message(namespace, text),
        )
        .map_err(|why| Refused::Device {
            why: why.to_string(),
        })
    }
}
