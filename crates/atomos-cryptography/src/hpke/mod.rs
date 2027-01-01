// SPDX-License-Identifier: Apache-2.0

//! Hybrid public key encryption (HPKE, RFC 9180) with the one suite the
//! standard wraps a key to its holders by ([`crate::policy`]'s key-wrapping
//! row; roadmap M4.92): the KEM MLKEM1024-P384 (0x0051;
//! draft-ietf-hpke-pq-05 section 4, draft-irtf-cfrg-concrete-hybrid-kems-04
//! section 4.3) -- ML-KEM-1024 and P-384, their secrets joined by the C2PRI
//! combiner over SHA3-256 -- the KDF HKDF-SHA384 (0x0002) and the AEAD
//! AES-256-GCM (0x0002), in base mode.
//!
//! A recipient's key pair is derived from key material
//! ([`PrivateKey::derive`], HPKE's `DeriveKeyPair`), and its public half
//! is read and written as its 1665 bytes ([`PublicKey`]). A sender
//! encapsulates a fresh shared secret to it, sends the encapsulated key
//! ([`EncapsulatedKey`]) and seals its messages under the context the key
//! schedule makes ([`SenderContext`]); the recipient opens them, in their
//! order, under its own ([`RecipientContext`]); and both export the same
//! secrets of their context. A sender's context only seals and a
//! recipient's only opens, as RFC 9180 section 5.2 asks, by their types.
//!
//! Every primitive is OpenSSL's: ML-KEM-1024 ([`crate::kem`]), P-384's
//! points and ECDH, SHAKE256, SHA3-256, HKDF-SHA384 and AES-256-GCM.
//! OpenSSL's own HPKE (`OSSL_HPKE_*`) offers RFC 9180's Diffie-Hellman
//! KEMs alone and takes no other KEM's secret, so the construction around
//! the primitives -- the hybrid KEM, the labelled derivations, the key
//! schedule and the contexts -- is written here, as the specifications
//! write it, and held to their published vectors: draft-ietf-hpke-pq-05
//! appendix A.6 (`DeriveKeyPair` of `ikmR`, the key schedule, ten
//! messages and five exports) and draft-irtf-cfrg-concrete-hybrid-kems-04
//! appendix B.3 (ten of the hybrid KEM's key pairs, decapsulations and
//! ephemeral points). The revisions followed: draft-ietf-hpke-pq-05,
//! draft-irtf-cfrg-hybrid-kems-12, draft-irtf-cfrg-concrete-hybrid-kems-04
//! and draft-ietf-hpke-hpke-06 (its one-stage `LabeledDerive`, which
//! `DeriveKeyPair` takes).
//!
//! Every key atomos wraps to a holder is wrapped by this suite's one
//! [`wrap`] and opened by its one [`unwrap`], in one form ([`Wrapped`]),
//! and a container that wraps one key to several holders carries the key's
//! [`Commitment`] (decision 0074; simpler-r29's finding 6, archreview-r155's
//! finding 6).
//!
//! Base mode alone: the PSK and authenticated modes are no part of the
//! standard's suite, and are not written.
//!
//! Secrets -- the key material, the seeds, the shared secrets, the key
//! schedule's keys and an opened message -- live in `atomos_secret`'s
//! boxes, wiped when they go, and nothing of a key or a context's keys is
//! printed.

mod context;
mod hybrid;
mod wrap;

pub use context::{RecipientContext, SenderContext, TAG, Unopened};
pub use hybrid::{
    ENCAPSULATED_KEY, EncapsulatedKey, KEY_MATERIAL, PUBLIC_KEY, PrivateKey, PublicKey,
};
pub use wrap::{COMMITMENT, Commitment, Unreadable, WRAPPED, Wrapped, unwrap, wrap};

#[cfg(test)]
mod tests;
