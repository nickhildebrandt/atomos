// SPDX-License-Identifier: Apache-2.0

//! The velocity brake log's checkpoint key (decision 0097): an ECDSA signing
//! key the TPM makes under the storage parent, which signs the brake log's
//! checkpoints through the device signer and nothing else. The device
//! signer makes it for Setup's installation unit alone
//! (`atomos_signer::admission::INSTALLATION`, D-20261227-1526-11).
//!
//! **Built, and asked by no program yet.** The brake log's writer still
//! signs with the composite seed it keeps on the ESP, which a copy of the
//! ESP signs with as well -- an open weakness; its move onto this key, and
//! the purpose's new name with it, are 01-brakestateless's (item 4, the
//! coordinator's ruling of 2026-12-30 on block tpmsigner's review).
//!
//! **Its attributes** ([`ATTRIBUTES`], the one way a key of this kind is
//! made):
//!
//! - `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`: the TPM made its
//!   secret and it never leaves the TPM or its parent, so a kept key that
//!   loads was made here, and a copy of the ESP signs nothing.
//! - `sign`, neither `restricted` nor `decrypt`: it signs the digest of the
//!   message the signer builds from a checkpoint's typed fields
//!   ([`message`]).
//! - `userWithAuth` with the empty authorization, and no policy: the log is
//!   written whenever an update is judged, in every phase of a boot and on
//!   every boot path, so no PCR binds it; its gate is who may open the TPM
//!   -- the device signer alone of every program an image runs -- and whom
//!   the signer admits to sign a checkpoint.
//! - `noDA`: a lockout others' wrong PINs cause must not stop the brake.
//! - `adminWithPolicy` clear, as every key of atomos's that an identity may
//!   certify later.
//!
//! The set is no other key's of atomos's: the anchor key and the usage keys
//! have `userWithAuth` clear and a policy, the attestation key is
//! `restricted`; so a kept key of one is refused as another's.
//!
//! **Its curve**: P-384 where the TPM offers it, else P-256, ECDSA over the
//! curve's digest ([`crate::key::curve`]).
//!
//! **Kept** as a [`KeyBlob`], the caller's to keep; where the log's writer
//! keeps it is 01-brakestateless's to say.
//!
//! **Its message** ([`message`]): a checkpoint of the brake log, as
//! `atomos-ledger` signs a note with a TPM's ECDSA key -- the ledger's
//! namespace's context, then the checkpoint's text, whose origin is the
//! brake log's ([`ORIGIN`]) and never a caller's. The context is its length
//! and `atomos/ledger/v1`, so the message begins with the byte 16: never
//! `TPM_GENERATED_VALUE`'s `0xff` nor the journal anchor's prefix's `a`.
//! Whoever reads the log checks the signature as it checks any note's
//! (`atomos_ledger::checkpoint::verified`).

use atomos_cryptography::signature::Namespace;
use atomos_cryptography::tpm::{Template, Tpm, attribute};
use atomos_ledger::checkpoint::Checkpoint;
use atomos_ledger::hash::Hash;

use crate::Error;
use crate::key::{self, KeyBlob, Public};
use crate::parent::StorageParent;

/// The checkpoint key's `TPMA_OBJECT`: `fixedTPM`, `fixedParent`,
/// `sensitiveDataOrigin`, `userWithAuth`, `noDA` and `sign`; nothing else.
pub const ATTRIBUTES: u32 = attribute::FIXED_TPM
    | attribute::FIXED_PARENT
    | attribute::SENSITIVE_DATA_ORIGIN
    | attribute::USER_WITH_AUTH
    | attribute::NO_DA
    | attribute::SIGN;

/// The velocity brake log's origin: the first line of each of its
/// checkpoints, and the name its verifier key carries.
pub const ORIGIN: &str = "atomos-brake";

/// What the checkpoint key signs for the brake log's checkpoint of a tree
/// of `size` leaves and `root`, anchored where `anchored` and pruned where
/// `pruned` says: the ledger's namespace's context and the checkpoint's
/// text under [`ORIGIN`]. A reader of the log takes it only where `pruned`
/// is at most `size`; the signer's protocol refuses another before it is
/// asked (`atomos_signer::protocol::CheckpointHead`).
#[must_use]
pub fn message(size: u64, root: Hash, anchored: Option<u64>, pruned: Option<u64>) -> Vec<u8> {
    let text = Checkpoint {
        origin: ORIGIN.to_owned(),
        size,
        root,
        anchored,
        pruned,
    }
    .text();
    atomos_ledger::key::ecdsa_message(Namespace::Ledger, text.as_bytes())
}

/// What the checkpoint key is called where a key is held to it.
const KEY: &str = "the brake log's checkpoint key";

/// The template the checkpoint key is made to on `curve`.
#[must_use]
pub fn template(curve: atomos_cryptography::public_key::Curve) -> Template {
    Template {
        attributes: ATTRIBUTES,
        curve,
        policy: None,
    }
}

/// A new checkpoint key, made by `tpm` under `parent`, with its public
/// half.
///
/// # Errors
///
/// [`Error::Tpm`] where the TPM does not make it.
pub fn create(tpm: &mut Tpm, parent: &StorageParent) -> Result<(KeyBlob, Public), Error> {
    let curve = key::curve(tpm)?;
    let blob = KeyBlob::of(tpm.create(parent.handle(), &template(curve))?);
    let public = check(tpm, parent, &blob)?;
    Ok((blob, public))
}

/// `blob` held to the checkpoint key: loaded under `parent` -- so made by
/// this TPM --, an ECDSA key of its curve's digest, of exactly
/// [`ATTRIBUTES`] and no policy; its public half.
///
/// # Errors
///
/// [`Error::Tpm`] where it does not load; [`Error::NotTheKey`] where it is
/// another key, naming how -- one that can leave the TPM among them.
pub fn check(tpm: &mut Tpm, parent: &StorageParent, blob: &KeyBlob) -> Result<Public, Error> {
    let (public, policy) = key::held(tpm.loaded(parent.handle(), blob.pair())?, ATTRIBUTES, KEY)?;
    if !policy.is_empty() {
        return Err(Error::NotTheKey {
            key: KEY,
            why: format!("it has the policy {}", atomos_hexadecimal::encode(&policy)),
        });
    }
    Ok(public)
}

/// `message` signed by the checkpoint key `blob` under `parent`: ECDSA over
/// the curve's digest of it, as DER.
///
/// # Errors
///
/// [`Error::Tpm`] where the TPM refuses; [`Error::NotTheKey`] for another
/// key.
pub fn sign(
    tpm: &mut Tpm,
    parent: &StorageParent,
    blob: &KeyBlob,
    message: &[u8],
) -> Result<Vec<u8>, Error> {
    let public = check(tpm, parent, blob)?;
    let (r, s) = tpm.sign_with_empty_authorization(
        parent.handle(),
        blob.pair(),
        public.curve,
        &public.curve.digest(message),
    )?;
    key::signature(&r, &s)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{ATTRIBUTES, ORIGIN, message};

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TPM-32. Technique: property. Oracle: specification
        /// (C2SP tlog-checkpoint; `atomos_ledger::checkpoint::read`).
        /// Every message is the ledger's context and a checkpoint of the
        /// brake log that reads back as the typed fields it was built from,
        /// under the brake log's origin, and nothing else.
        #[test]
        fn a_checkpoint_s_message_is_the_ledger_s_context_and_the_brake_log_s_checkpoint(
            size in any::<u64>(),
            root in any::<[u8; 32]>(),
            anchored in proptest::option::of(any::<u64>()),
            pruned in proptest::option::of(any::<u64>()),
        ) {
            let pruned = pruned.map(|pruned| pruned.min(size));
            let message = message(size, root, anchored, pruned);
            let context = atomos_cryptography::signature::Namespace::Ledger.field();
            let text = message.strip_prefix(context).expect("the context first");
            let read = atomos_ledger::checkpoint::read(
                std::str::from_utf8(text).expect("text"),
            )
            .expect("a checkpoint");
            prop_assert_eq!(read.origin.as_str(), ORIGIN);
            prop_assert_eq!(
                (read.size, read.root, read.anchored, read.pruned),
                (size, root, anchored, pruned)
            );
        }
    }

    /// Verifies: REQ-TPM-32, REQ-TPM-8. Technique: partition. Oracle:
    /// specification. A checkpoint's message is no other purpose's: it
    /// begins with the context's length, never the journal anchor's prefix
    /// (`atomos journal ...`) nor `TPM_GENERATED_VALUE`.
    #[test]
    fn a_checkpoint_s_message_begins_unlike_any_other_purpose_s() {
        let message = message(0, [0; 32], Some(1), None);
        assert_eq!(message.first(), Some(&16));
        assert_ne!(message.first(), Some(&b'a'));
        assert_ne!(message.first(), Some(&0xff));
    }

    /// Verifies: REQ-TPM-32. Technique: partition. Oracle: specification
    /// (TPM 2.0 Part 2, §8.3: the bits of `TPMA_OBJECT`).
    #[test]
    fn the_checkpoint_key_s_attributes_are_its_six_bits_and_no_other_key_s() {
        // fixedTPM 1, fixedParent 4, sensitiveDataOrigin 5, userWithAuth 6,
        // noDA 10, sign 18; adminWithPolicy 7, restricted 16, decrypt 17
        // clear.
        assert_eq!(
            ATTRIBUTES,
            (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 10) | (1 << 18)
        );
        // The anchor key's, which the usage keys share, and the attestation
        // key's.
        for other in [crate::key::ATTRIBUTES, crate::attestation::ATTRIBUTES] {
            assert_ne!(ATTRIBUTES, other);
        }
    }
}
